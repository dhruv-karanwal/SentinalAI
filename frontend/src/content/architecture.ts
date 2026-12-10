// The system architecture graph on the About page (DESIGN.md 7): every node is a real part of the
// code, named with the module that implements it. Columns run left to right in the order data
// moves; `y` is the row inside the column (0..2, fractions allowed). Sub-nodes hang under the agent
// team the way a model, tools and memory attach to an agent. Schematic: edges show what feeds what,
// not every call.

import type { IconName } from '../icons.tsx';

export interface ArchNode {
  id: string;
  col: number;
  y: number;
  label: string;
  meta: string;
  icon: IconName;
  /** trigger = a source (rounded left side), sub = attached to the agent team */
  kind?: 'trigger' | 'sub';
  what: string;
  parts: readonly string[];
}

export interface ArchEdge {
  from: string;
  to: string;
  /** optional path, or a sub-node attachment */
  dashed?: boolean;
  /** live count printed on the edge after the run (from the overview API) */
  count?: 'alerts' | 'incidents';
}

export const ARCH_COLUMNS: readonly string[] = ['Sources', 'Collect', 'Normalize', 'Store', 'Detect and triage', 'Investigate', 'Verify', 'Respond'];

export const ARCH_NODES: readonly ArchNode[] = [
  { id: 'replay', col: 0, y: 0.5, label: 'Dataset replay', meta: 'AIT-ADS, 3 detectors', icon: 'play', kind: 'trigger', what: 'Reads the recorded AIT-ADS alerts of one scenario in time order, as if they were arriving now.', parts: ['platform/collectors.py', 'alert_pipeline.py', 'Wazuh, Suricata, AMiner files'] },
  { id: 'live', col: 0, y: 1.5, label: 'Live Wazuh agents', meta: 'consenting laptops', icon: 'entity', kind: 'trigger', what: 'Tails the alerts a Wazuh manager writes for enrolled machines. Live data is a platform demo, never study data.', parts: ['platform/live.py', 'CLI live-ingest', 'scenario "live"'] },
  { id: 'stream', col: 1, y: 1, label: 'Stream', meta: 'in-memory or Kafka', icon: 'arrowRight', what: 'Decouples the collectors from the consumer so a burst of alerts queues instead of being lost.', parts: ['platform/stream.py', 'platform/consumer.py (batched)'] },
  { id: 'normalize', col: 2, y: 1, label: 'Normalize and enrich', meta: 'reject, never coerce', icon: 'filter', what: 'Maps every detector record to one alert schema; a bad record is rejected and counted, never silently fixed.', parts: ['ingestion/alert_normalizer.py', 'platform/enrichment.py', 'schemas/alert.py'] },
  { id: 'store', col: 3, y: 1, label: 'Stores', meta: 'SQLite or PostgreSQL', icon: 'alerts', what: 'Keeps alerts, incidents, reports and the audit log; labels live in a separate truth area the agents cannot read.', parts: ['storage/db.py (migrations)', 'storage/search.py (FTS5 or OpenSearch)', 'storage/objects.py'] },
  { id: 'sigma', col: 3, y: 0, label: 'Sigma rules', meta: '90 of 256 rules compile', icon: 'search', what: 'Re-checks the stored log lines with community Sigma rules; rules whose fields are not in these logs are skipped by counted reason.', parts: ['detection/sigma_engine.py', 'detection/sigma_report.py'] },
  { id: 'triage', col: 4, y: 1, label: 'Triage', meta: 'dedup, group, rank', icon: 'incidents', what: 'Groups related alerts by host and IP within 300 s into incidents and ranks them with a first-match severity table.', parts: ['detection/triage.py', 'SEVERITY_TABLE H1-L1', 'span cap 3600 s'] },
  { id: 'attack', col: 4, y: 2, label: 'ATT&CK mapping', meta: 'native ids and rule table', icon: 'graph', what: 'Tags alerts with MITRE ATT&CK techniques from the detector’s own ids or a reviewed rule table, never a guess.', parts: ['intel/attack.py', 'intel/ioc.py'] },
  { id: 'team', col: 5, y: 1, label: 'Agent team', meta: 'LangGraph, 6 agents', icon: 'users', what: 'A supervisor routes the case to six agents: log analysis, correlation, knowledge retrieval, anomaly analysis, investigation and report generation. One shared budget.', parts: ['agent/graph.py', 'agent/matched.py (same budget as one agent)', 'agent/copilot.py'] },
  { id: 'model', col: 5, y: 2.75, label: 'Model', meta: 'local', icon: 'chat', kind: 'sub', what: 'A local model behind an OpenAI-compatible endpoint (Ollama, qwen2.5 7B). No paid API, temperature 0.', parts: ['agent/client.py', 'agent/protocol.py (strict JSON)'] },
  { id: 'tools', col: 5, y: 2.75, label: 'Tools', meta: 'alerts, ATT&CK', icon: 'settings', kind: 'sub', what: 'The only way agents see data: list, get and search alerts, raw log lines, and ATT&CK search (bge-small and BM25 hybrid). Opaque ids, no labels.', parts: ['agent/tools.py', 'agent/rag_tool.py', 'rag/retriever.py'] },
  { id: 'memory', col: 5, y: 2.75, label: 'Memory', meta: 'shared notes', icon: 'copy', kind: 'sub', what: 'Notes one agent writes and the next one reads, plus a vector memory to search them.', parts: ['agent/multi_tools.py'] },
  { id: 'verifier', col: 6, y: 1, label: 'Verifier', meta: 'drops unsupported claims', icon: 'check', what: 'Checks every cited alert and every claim against the evidence; anything not supported is dropped and counted.', parts: ['agent/verifier.py', 'evaluation/case_scoring.py (no AI judge)'] },
  { id: 'reports', col: 7, y: 0, label: 'Reports', meta: 'JSON, CSV, PDF', icon: 'reports', what: 'Incident reports with timeline, entity graph, techniques and recommended playbook actions.', parts: ['outputs/reports.py', 'outputs/playbooks.py'] },
  { id: 'approvals', col: 7, y: 1, label: 'Approvals', meta: 'four-eyes, simulated', icon: 'approvals', what: 'A response action runs only after a second person approves it; execution is simulated and happens once.', parts: ['outputs/approvals.py', 'audit log'] },
  { id: 'console', col: 7, y: 2, label: 'Console', meta: 'analysts and copilot', icon: 'overview', what: 'This console: queue, evidence, reports, the copilot with verified citations, feedback.', parts: ['api/ (FastAPI, JWT, roles)', 'frontend/'] },
];

export const ARCH_EDGES: readonly ArchEdge[] = [
  { from: 'replay', to: 'stream' },
  { from: 'live', to: 'stream' },
  { from: 'stream', to: 'normalize' },
  { from: 'normalize', to: 'store' },
  { from: 'normalize', to: 'sigma' },
  { from: 'store', to: 'triage', count: 'alerts' },
  { from: 'store', to: 'attack' },
  { from: 'sigma', to: 'triage', dashed: true },
  { from: 'triage', to: 'team', count: 'incidents' },
  { from: 'attack', to: 'team' },
  { from: 'model', to: 'team', dashed: true },
  { from: 'tools', to: 'team', dashed: true },
  { from: 'memory', to: 'team', dashed: true },
  { from: 'team', to: 'verifier' },
  { from: 'verifier', to: 'reports' },
  { from: 'verifier', to: 'approvals' },
  { from: 'verifier', to: 'console' },
];
