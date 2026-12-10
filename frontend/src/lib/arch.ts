// Geometry and run state of the About architecture graph (DESIGN.md 7). Pure: the component
// measures its width and calls archLayout; tiles sit at column centres, edges are cubic curves from
// a tile's right port to the next tile's left port, sub-nodes attach from below with a curve into
// the tile's bottom. The "run" plays once: step s = the column that is running.

import { ARCH_COLUMNS, ARCH_EDGES, ARCH_NODES, type ArchEdge, type ArchNode } from '../content/architecture.ts';

/** tile edge length and sub-node radius in px (multiples of 4) */
export const TILE = 48;
export const SUB_R = 16;
const ROW = 128;
const TOP = 32;
/** horizontal spacing of the sub-nodes under their tile */
const SUB_DX = 48;
const LABEL_H = 48;
/** sub-node wires end under the tile's label and meta, not across them */
export const SUB_ATTACH = 64;

export interface PlacedNode extends ArchNode {
  x: number;
  y: number;
}

export interface PlacedEdge extends ArchEdge {
  d: string;
  /** column of the source: the edge draws after that column has run */
  col: number;
  /** midpoint, for the count label */
  mx: number;
  my: number;
}

export interface ArchLayout {
  width: number;
  height: number;
  nodes: PlacedNode[];
  edges: PlacedEdge[];
}

const r1 = (n: number): number => Math.round(n * 10) / 10;

export function archLayout(width: number, nodes: readonly ArchNode[] = ARCH_NODES, edges: readonly ArchEdge[] = ARCH_EDGES): ArchLayout {
  const colW = width / ARCH_COLUMNS.length;
  const subs = nodes.filter((n) => n.kind === 'sub');
  const placed: PlacedNode[] = nodes.map((n) => {
    const cx = (n.col + 0.5) * colW;
    // sub-nodes fan out to the right of their tile's centre, where the column below is empty
    const k = subs.indexOf(n);
    const x = k >= 0 ? cx + (k - 0.5) * SUB_DX : cx;
    return { ...n, x: r1(x), y: r1(TOP + TILE / 2 + n.y * ROW) };
  });
  const at = new Map(placed.map((p) => [p.id, p]));
  const out: PlacedEdge[] = edges.map((e) => {
    const a = at.get(e.from)!;
    const b = at.get(e.to)!;
    if (a.kind === 'sub') {
      const [x1, y1, x2, y2] = [a.x, r1(a.y - SUB_R), b.x, r1(b.y + TILE / 2 + SUB_ATTACH)];
      const dy = r1((y1 - y2) / 2);
      return { ...e, col: a.col, d: `M ${x1} ${y1} C ${x1} ${r1(y1 - dy)} ${x2} ${r1(y2 + dy)} ${x2} ${y2}`, mx: r1((x1 + x2) / 2), my: r1((y1 + y2) / 2) };
    }
    const [x1, y1, x2, y2] = [r1(a.x + TILE / 2), a.y, r1(b.x - TILE / 2), b.y];
    const dx = r1(Math.max(24, (x2 - x1) / 2));
    return { ...e, col: a.col, d: `M ${x1} ${y1} C ${r1(x1 + dx)} ${y1} ${r1(x2 - dx)} ${y2} ${x2} ${y2}`, mx: r1((x1 + x2) / 2), my: r1((y1 + y2) / 2) };
  });
  const bottom = Math.max(...placed.map((p) => p.y + (p.kind === 'sub' ? SUB_R : TILE / 2)));
  return { width, height: Math.ceil(bottom + LABEL_H), nodes: placed, edges: out };
}

/** Steps 0..ARCH_LAST-1 run one column each; ARCH_LAST = finished. -1 = not started. */
export const ARCH_LAST = ARCH_COLUMNS.length;

export type NodeState = 'idle' | 'running' | 'done';

export const nodeState = (col: number, step: number): NodeState => (step < col ? 'idle' : step === col ? 'running' : 'done');

export const edgeDrawn = (col: number, step: number): boolean => step > col;
