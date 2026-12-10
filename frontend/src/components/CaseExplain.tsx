// "Why did the agent answer that?" One case of a matched run, explained from the run files
// (GET /study/runs/{id}/cases/{n}/explain): the steps each arm took in order, the notes the graph
// agents left, the findings, and every claim and citation the verifier kept or dropped, with its
// reason. Nothing is generated here: every line is read from the transcripts and checkpoints.

import { useState } from 'react';

import { api, type CaseArm, type CaseStep, type StudyRun } from '../api.ts';
import { useLoad } from '../hooks.ts';
import { fmtInt } from '../lib/format.ts';
import { Term } from './Term.tsx';
import { ErrorNotice, Section, SkeletonLines, StatusTag } from './ui.tsx';

const ARM_NAME: Record<'single' | 'graph', string> = { single: 'Single agent', graph: 'Multi-agent graph' };

function stepText(s: CaseStep): string {
  switch (s.action) {
    case 'route':
      return `sends the case to ${s.to ?? '?'}`;
    case 'call_tool':
      return `calls ${s.tool ?? '?'}(${JSON.stringify(s.arguments ?? {})})`;
    case 'note':
      return `notes: ${s.text ?? ''}${s.alert_ids?.length ? ` [${s.alert_ids.length} alert${s.alert_ids.length === 1 ? '' : 's'}]` : ''}`;
    case 'final':
      return `answers: verdict ${s.verdict ?? 'none'}`;
    case 'repair':
      return `reply rejected, asked to repair: ${s.error ?? ''}`;
    case 'unparseable':
      return `reply was not valid JSON: ${s.text ?? ''}`;
    default:
      return s.action;
  }
}

function ArmPanel({ name, arm }: { name: 'single' | 'graph'; arm: CaseArm }) {
  return (
    <div className="card xai-arm">
      <h3>{ARM_NAME[name]}</h3>
      <p className="xai-summary">{arm.summary}</p>
      {arm.agents.length > 0 && (
        <p className="faint">
          Agents that ran: <span className="mono">{arm.agents.join(' → ')}</span>
        </p>
      )}
      <h4>Steps, in order</h4>
      <ol className="xai-steps">
        {arm.steps.map((s, i) => (
          <li key={i} data-action={s.action}>
            <span className="mono xai-agent">{s.agent}</span> <span>{stepText(s)}</span>
            {s.result && <pre className="xai-result mono">{s.result}</pre>}
          </li>
        ))}
      </ol>
      {arm.findings.length > 0 && (
        <>
          <h4>Findings</h4>
          <ul className="xai-list">
            {arm.findings.map((f, i) => (
              <li key={i}>
                {f.summary} <span className="faint">({fmtInt(f.alert_ids.length)} alerts cited)</span>
              </li>
            ))}
          </ul>
        </>
      )}
      <h4>
        Claims checked by the <Term id="verifier">verifier</Term>
      </h4>
      {arm.claims.length === 0 ? (
        <p className="faint">No claims in the answer.</p>
      ) : (
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>Alert</th>
                <th>Claim</th>
                <th>Verifier</th>
              </tr>
            </thead>
            <tbody>
              {arm.claims.map((c, i) => (
                <tr key={i}>
                  <td className="mono">{c.alert_id}</td>
                  <td>
                    {c.kind === 'quote' ? <q>{c.value}</q> : <span className="mono">{`${c.field} = ${c.value}`}</span>}
                  </td>
                  <td>
                    <StatusTag value={c.status === 'kept' ? 'verified' : 'dropped'} /> {c.reason && <span className="faint">{c.reason}</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function CaseExplain({ runs, label }: { runs: StudyRun[]; label: string }) {
  const [runPick, setRunPick] = useState<string | null>(null);
  const runId = runs.some((r) => r.run_id === runPick) ? runPick! : (runs[0]?.run_id ?? '');
  const cases = useLoad((signal) => (runId ? api.studyCases(runId, signal) : Promise.resolve({ cases: [] })), [runId]);
  const [casePick, setCasePick] = useState<number>(0);
  const list = cases.data?.cases ?? [];
  const index = list.some((c) => c.index === casePick) ? casePick : (list[0]?.index ?? 0);
  const exp = useLoad((signal) => (runId && list.length ? api.explainCase(runId, index, signal) : Promise.resolve(null)), [runId, index, list.length]);
  const e = exp.data;
  return (
    <Section
      id="st-xai"
      title="Explain a case: why did the agents answer that?"
      description={`Pick a run and a case to see each step the single agent and the multi-agent graph took, the notes the agents left, and which claims the verifier kept or dropped. Read from the run files; ${label}.`}
    >
      <div className="xai-pickers">
        <div className="field">
          <label htmlFor="xai-run">Run</label>
          <select id="xai-run" className="select" value={runId} onChange={(ev) => { setRunPick(ev.target.value); setCasePick(0); }}>
            {runs.map((r) => (
              <option key={r.run_id} value={r.run_id}>{`${r.scenario ?? '?'} · ${r.variant ?? '?'}`}</option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="xai-case">Case</label>
          <select id="xai-case" className="select" value={index} onChange={(ev) => setCasePick(Number(ev.target.value))}>
            {list.map((c) => (
              <option key={c.index} value={c.index}>
                {`Case ${c.index + 1} · ${c.alerts ?? 0} alert${c.alerts === 1 ? "" : "s"} · single ${c.verdicts.single ?? '-'}, graph ${c.verdicts.graph ?? '-'}`}
              </option>
            ))}
          </select>
        </div>
      </div>
      {cases.error && <ErrorNotice what="cases" error={cases.error} onRetry={cases.reload} />}
      {exp.error && <ErrorNotice what="explanation" error={exp.error} onRetry={exp.reload} />}
      {!e && !exp.error && <SkeletonLines lines={6} />}
      {e && (
        <>
          <p className="study-meta">
            Case {e.case.index + 1} of {fmtInt(list.length)}: {fmtInt(e.case.alerts ?? 0)} alert{e.case.alerts === 1 ? "" : "s"} in the window. Verdicts are the agents' answers; the case truth is not shown here (the charts above score it).
          </p>
          <div className="grid-12">
            {(['single', 'graph'] as const).map((a) => (
              <div className="col-6" key={a}>
                <ArmPanel name={a} arm={e.arms[a]} />
              </div>
            ))}
          </div>
        </>
      )}
    </Section>
  );
}
