import assert from 'node:assert/strict';
import { test } from 'node:test';

import { ARCH_COLUMNS, ARCH_EDGES, ARCH_NODES } from '../content/architecture.ts';
import { ARCH_LAST, archLayout, edgeDrawn, nodeState, SUB_ATTACH, SUB_R, TILE } from './arch.ts';

test('architecture graph: every edge joins two known nodes and runs forward (or up from a sub-node)', () => {
  const byId = new Map(ARCH_NODES.map((n) => [n.id, n]));
  assert.equal(byId.size, ARCH_NODES.length, 'node ids are unique');
  for (const e of ARCH_EDGES) {
    const a = byId.get(e.from);
    const b = byId.get(e.to);
    assert.ok(a && b, `${e.from} -> ${e.to}`);
    if (a.kind === 'sub') assert.equal(a.col, b.col, 'a sub-node attaches inside its column');
    else assert.ok(a.col < b.col, `${e.from} -> ${e.to} runs left to right`);
  }
  for (const n of ARCH_NODES) assert.ok(n.col >= 0 && n.col < ARCH_COLUMNS.length, n.id);
  // nothing is left unconnected
  for (const n of ARCH_NODES) assert.ok(ARCH_EDGES.some((e) => e.from === n.id || e.to === n.id), `${n.id} has an edge`);
});

test('layout: nodes sit in their column, nothing overlaps, edges start and end on ports', () => {
  for (const width of [880, 1180]) {
    const l = archLayout(width);
    assert.equal(l.width, width);
    const colW = width / ARCH_COLUMNS.length;
    for (const p of l.nodes) {
      assert.ok(p.x > p.col * colW && p.x < (p.col + 1) * colW + colW, `${p.id} x in or next to its column`);
      assert.ok(p.y > 0 && p.y < l.height, `${p.id} y inside the canvas`);
    }
    // tiles (and sub circles) never overlap
    for (const a of l.nodes)
      for (const b of l.nodes) {
        if (a.id >= b.id) continue;
        const ra = a.kind === 'sub' ? SUB_R : TILE / 2;
        const rb = b.kind === 'sub' ? SUB_R : TILE / 2;
        const apart = Math.abs(a.x - b.x) >= ra + rb || Math.abs(a.y - b.y) >= ra + rb;
        assert.ok(apart, `${a.id} and ${b.id} overlap at width ${width}`);
      }
    for (const e of l.edges) {
      const m = /^M ([\d.-]+) ([\d.-]+) C [\d.\s-]+ ([\d.-]+) ([\d.-]+)$/.exec(e.d);
      assert.ok(m, `path ${e.d}`);
      const a = l.nodes.find((n) => n.id === e.from)!;
      const b = l.nodes.find((n) => n.id === e.to)!;
      const near = (got: string | undefined, want: number, what: string) => assert.ok(Math.abs(Number(got) - want) < 0.11, `${e.from} -> ${e.to} ${what}`);
      if (a.kind === 'sub') {
        near(m[2], a.y - SUB_R, 'leaves the top of the circle');
        near(m[4], b.y + TILE / 2 + SUB_ATTACH, 'ends under the tile and its label');
      } else {
        near(m[1], a.x + TILE / 2, 'leaves the right port');
        near(m[3], b.x - TILE / 2, 'ends on the left port');
      }
    }
  }
});

test('run: one step per column, idle -> running -> done; edges draw once their source column is done', () => {
  assert.equal(ARCH_LAST, ARCH_COLUMNS.length);
  assert.equal(nodeState(3, -1), 'idle');
  assert.equal(nodeState(3, 2), 'idle');
  assert.equal(nodeState(3, 3), 'running');
  assert.equal(nodeState(3, 4), 'done');
  assert.equal(nodeState(7, ARCH_LAST), 'done', 'the last column ends done');
  assert.equal(edgeDrawn(2, 2), false);
  assert.equal(edgeDrawn(2, 3), true);
});
