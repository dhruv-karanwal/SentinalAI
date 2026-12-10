// System architecture as a node canvas (DESIGN.md 7): every real part of the platform as a tile,
// wired left to right the way data moves, with the model, tools and memory attached under the agent
// team. When the canvas scrolls into view it plays one "run": each column turns running, then done
// with a check, and its outgoing edges draw in while one packet travels each edge. It plays once;
// Replay plays it again. Counts on two edges come from the overview API. Selecting a tile opens
// what it does and the modules behind it. Reduced motion shows the finished run at once; below
// 700 px the canvas becomes a list in the same order.

import { useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';

import type { Overview } from '../../api.ts';
import { ARCH_COLUMNS, ARCH_EDGES, ARCH_NODES } from '../../content/architecture.ts';
import { Icon } from '../../icons.tsx';
import { ARCH_LAST, archLayout, edgeDrawn, nodeState, SUB_R, TILE } from '../../lib/arch.ts';
import { fmtInt } from '../../lib/format.ts';
import { LIVE_SCENARIO } from '../../lib/live.ts';
import { prefersReducedMotion } from '../../lib/motion.ts';
import { useSeen } from '../motion.tsx';
import { useNarrow } from '../narrow.ts';
import { Button } from '../ui.tsx';
import { FLOW_DETECTORS, tokenMs } from './PipelineFlow.tsx';

export function ArchitectureFlow({ overview, scenario }: { overview: Overview | null; scenario: string | null }) {
  const narrow = useNarrow();
  const box = useRef<HTMLDivElement | null>(null);
  const seen = useSeen(box, '0px 0px -25% 0px');
  const [width, setWidth] = useState(0);
  const [step, setStep] = useState(-1);
  const [run, setRun] = useState(0);
  const [picked, setPicked] = useState<string | null>(null);
  const [hot, setHot] = useState<string | null>(null);

  useLayoutEffect(() => {
    const el = box.current;
    if (!el) return;
    const measure = () => setWidth(el.clientWidth);
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [narrow]);

  useEffect(() => {
    if (!seen) return;
    const each = 2 * tokenMs('--dur-slow') + 4 * tokenMs('--stagger');
    if (prefersReducedMotion() || each <= 0) {
      setStep(ARCH_LAST);
      return;
    }
    setStep(-1);
    const timers: number[] = [];
    const raf = requestAnimationFrame(() => {
      for (let s = 0; s <= ARCH_LAST; s += 1) timers.push(window.setTimeout(() => setStep(s), (s + 1) * each));
    });
    return () => {
      cancelAnimationFrame(raf);
      timers.forEach((t) => window.clearTimeout(t));
    };
  }, [seen, run]);

  const layout = useMemo(() => (width > 0 ? archLayout(width) : null), [width]);
  const live = scenario === LIVE_SCENARIO;
  const off = live ? 'replay' : 'live';
  const counts = { alerts: overview?.alerts, incidents: overview?.status.incidents };
  const focus = hot ?? picked;
  const near = (id: string) => !focus || id === focus || ARCH_EDGES.some((e) => (e.from === focus && e.to === id) || (e.to === focus && e.from === id));
  const node = ARCH_NODES.find((n) => n.id === picked) ?? null;
  const done = step >= ARCH_LAST;
  const running = step >= 0 && step < ARCH_LAST ? ARCH_COLUMNS[step] : null;

  const onKey = (e: KeyboardEvent<HTMLElement>) => {
    const btns = Array.from(e.currentTarget.querySelectorAll<HTMLButtonElement>('.ar-node'));
    const i = btns.indexOf(document.activeElement as HTMLButtonElement);
    if (i < 0) return;
    const to = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? (i + 1) % btns.length : e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? (i - 1 + btns.length) % btns.length : e.key === 'Home' ? 0 : e.key === 'End' ? btns.length - 1 : -1;
    if (to < 0) return;
    e.preventDefault();
    btns[to]?.focus();
  };

  return (
    <div className="ar-flow">
      <div className="ab-flow-bar">
        <span className="ar-status" aria-live="polite">
          {step < 0 ? 'Ready to run' : done ? `Run finished: ${ARCH_NODES.length} parts, ${ARCH_EDGES.length} connections` : `Running: ${running}`}
        </span>
        <span className="ab-tag">Schematic</span>
        <Button className="ab-replay" kind="ghost" icon="refresh" onClick={() => setRun((r) => r + 1)} disabled={!seen || !done}>
          Replay
        </Button>
      </div>

      {narrow ? (
        <ol className="ar-list" ref={box as never} onKeyDown={onKey}>
          {ARCH_COLUMNS.map((c, col) => (
            <li key={c}>
              <span className="ar-col">{c}</span>
              {ARCH_NODES.filter((n) => n.col === col).map((n) => (
                <button key={n.id} type="button" className="ar-node ar-row" aria-pressed={picked === n.id} aria-controls="ar-inspect" onClick={() => setPicked(picked === n.id ? null : n.id)}>
                  <Icon name={n.icon} />
                  <span>{n.label}</span>
                  <span className="ar-meta">{n.id === off ? 'not the chosen source' : n.meta}</span>
                </button>
              ))}
            </li>
          ))}
        </ol>
      ) : (
        <div className="ar-scroll">
          <div className="ar-cols" aria-hidden="true">
            {ARCH_COLUMNS.map((c, i) => (
              <span key={c} data-on={step >= i ? '' : undefined}>
                {c}
              </span>
            ))}
          </div>
          <div
            className="ar-canvas"
            ref={box}
            role="group"
            aria-label="System architecture, schematic. Alerts come from a dataset replay or live Wazuh agents, pass a stream, are normalized and stored, checked by Sigma rules, mapped to ATT&CK and grouped into incidents by triage; an agent team with a local model, tools and memory investigates, the verifier drops unsupported claims, and the result goes to reports, approvals and the console."
            style={{ height: layout?.height ?? 0 }}
            onKeyDown={onKey}
            onMouseLeave={() => setHot(null)}
          >
            {layout && (
              <>
                <svg className="ar-wires" width={layout.width} height={layout.height} aria-hidden="true">
                  {layout.edges.map((e) => (
                    <path
                      key={`${e.from}-${e.to}`}
                      d={e.d}
                      pathLength={1}
                      className="ar-edge"
                      data-dashed={e.dashed || e.from === off ? '' : undefined}
                      data-drawn={edgeDrawn(e.col, step) ? '' : undefined}
                      data-dim={focus && !(e.from === focus || e.to === focus) ? '' : undefined}
                    />
                  ))}
                  {layout.nodes
                    .filter((n) => n.kind !== 'sub')
                    .flatMap((n) => [
                      ARCH_EDGES.some((e) => e.to === n.id && ARCH_NODES.find((x) => x.id === e.from)?.kind !== 'sub') && <circle key={`${n.id}-in`} className="ar-port" cx={n.x - TILE / 2} cy={n.y} r={3} />,
                      ARCH_EDGES.some((e) => e.from === n.id) && <circle key={`${n.id}-out`} className="ar-port" cx={n.x + TILE / 2} cy={n.y} r={3} />,
                    ])}
                </svg>

                {layout.edges.map((e) =>
                  edgeDrawn(e.col, step) && !e.dashed && e.from !== off ? <i key={`p-${run}-${e.from}-${e.to}`} className="ar-packet" style={{ offsetPath: `path('${e.d}')` }} aria-hidden="true" /> : null,
                )}

                {layout.edges.map((e) => {
                  const n = e.count ? counts[e.count] : undefined;
                  return n === undefined ? null : (
                    <span key={`c-${e.from}-${e.to}`} className="ar-count num" style={{ left: e.mx, top: e.my }} data-shown={edgeDrawn(e.col, step) ? '' : undefined}>
                      {fmtInt(n)} {e.count}
                    </span>
                  );
                })}

                {layout.nodes.map((n) => {
                  const colW = layout.width / ARCH_COLUMNS.length;
                  const size = n.kind === 'sub' ? 2 * SUB_R : TILE;
                  const isOff = n.id === off;
                  return (
                    <button
                      key={n.id}
                      type="button"
                      className="ar-node"
                      data-kind={n.kind}
                      data-state={nodeState(n.col, step)}
                      data-off={isOff ? '' : undefined}
                      data-dim={!near(n.id) ? '' : undefined}
                      aria-pressed={picked === n.id}
                      aria-controls="ar-inspect"
                      style={{ left: n.x - (n.kind === 'sub' ? colW / 4 : colW / 2), top: n.y - size / 2, width: n.kind === 'sub' ? colW / 2 : colW }}
                      onClick={() => setPicked(picked === n.id ? null : n.id)}
                      onMouseEnter={() => setHot(n.id)}
                      onFocus={() => setHot(n.id)}
                      onBlur={() => setHot(null)}
                    >
                      <span className="ar-tile">
                        <Icon name={n.icon} />
                        <span className="ar-check" aria-hidden="true">
                          <Icon name="check" />
                        </span>
                      </span>
                      <span className="ar-label">{n.label}</span>
                      {n.kind !== 'sub' && (
                        <span className="ar-meta">
                          {n.id === 'replay' && !isOff
                            ? FLOW_DETECTORS.map((d) => <i key={d} className="ab-mark" data-det={d} aria-hidden="true" />)
                            : null}
                          {isOff ? 'not the chosen source' : n.meta}
                        </span>
                      )}
                    </button>
                  );
                })}
              </>
            )}
          </div>
        </div>
      )}

      <div id="ar-inspect" className="ar-inspect" role="region" aria-label="Selected part" hidden={!node}>
        {node && (
          <>
            <div className="ar-inspect-head">
              <Icon name={node.icon} />
              <h3>{node.label}</h3>
              <span className="ar-meta">{ARCH_COLUMNS[node.col]}</span>
              <Button kind="ghost" icon="close" onClick={() => setPicked(null)}>
                Close
              </Button>
            </div>
            <p>{node.what}</p>
            <ul className="ab-comps">
              {node.parts.map((p) => (
                <li key={p}>{p}</li>
              ))}
            </ul>
          </>
        )}
      </div>
      {!node && <p className="ab-hint">Select a part to see what it does and the code behind it.</p>}
    </div>
  );
}
