import assert from 'node:assert/strict';
import { test } from 'node:test';

import { autoRefreshes, isLive, LIVE_POLL_MS, newAlerts, sourceOf } from './live.ts';

test('only the scenario named live is live (backend app/platform/live.py LIVE_SCENARIO)', () => {
  assert.equal(isLive('live'), true);
  assert.equal(isLive('russellmitchell'), false);
  assert.equal(isLive(null), false);
});

test('source text says where the alerts come from and that live has no ground truth', () => {
  assert.equal(sourceOf('live').label, 'live Wazuh agents');
  assert.match(sourceOf('live').note, /no ground truth/);
  assert.equal(sourceOf('shaw').label, 'dataset replay');
  assert.match(sourceOf('shaw').note, /AIT-ADS/);
});

test('new alerts never go negative (a rebuild or another store can lower the count)', () => {
  assert.equal(newAlerts(120, 168), 48);
  assert.equal(newAlerts(168, 168), 0);
  assert.equal(newAlerts(200, 168), 0);
  assert.equal(newAlerts(null, 168), 0);
});

test('only the dashboards refresh by themselves; work screens keep the selection and ask first', () => {
  assert.equal(autoRefreshes('/overview'), true);
  assert.equal(autoRefreshes('/executive'), true);
  assert.equal(autoRefreshes('/incidents'), false);
  assert.equal(autoRefreshes('/alerts'), false);
  assert.ok(LIVE_POLL_MS >= 5000, 'no faster than live-ingest polls');
});
