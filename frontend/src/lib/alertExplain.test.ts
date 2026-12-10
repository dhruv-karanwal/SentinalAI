import assert from 'node:assert/strict';
import { test } from 'node:test';

import { explainAlert, type ExplainInput } from './alertExplain.ts';

// Record shapes copied from real Wazuh alerts (live source, 2026-12-10) and AIT-ADS rows; values SYNTHETIC.
const wazuh = (rule: Record<string, unknown>, data: Record<string, unknown> = {}, extra: Record<string, unknown> = {}): ExplainInput => ({
  detector: 'wazuh',
  rule_id: String(rule.id),
  rule_name: String(rule.description ?? ''),
  severity: Number(rule.level),
  raw: { rule, data, agent: { id: '001', name: 'lab-laptop' }, ...extra },
});

const all = (e: ReturnType<typeof explainAlert>) => [e.kind, e.what, e.serious, e.check, ...e.facts.map((f) => `${f.label} ${f.value}`)].join(' | ');

test('failed settings check: names the setting, the benchmark and says it is a gap, not an attack', () => {
  const e = explainAlert(wazuh({ id: '19007', level: 7, groups: ['sca'], description: "CIS ...: Ensure 'Enforce password history' is set to '24 or more password(s)'." }, {
    sca: { type: 'check', policy: 'CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0', check: { title: "Ensure 'Enforce password history' is set to '24 or more password(s)'.", result: 'failed', rationale: 'Reused passwords are easier to guess.' } },
  }));
  assert.equal(e.kind, 'Security settings check');
  assert.match(e.what, /Enforce password history/);
  assert.match(e.what, /CIS Microsoft Windows 11/);
  assert.match(e.what, /did not pass/);
  assert.match(e.serious, /not an attack/);
  assert.deepEqual(e.facts.find((f) => f.label === 'Why the benchmark asks for it')?.value, 'Reused passwords are easier to guess.');
});

test('passed check and the scan summary say so with the real numbers', () => {
  const ok = explainAlert(wazuh({ id: '19008', level: 3, groups: ['sca'] }, { sca: { type: 'check', policy: 'P', check: { title: 'Ensure X.', result: 'passed' } } }));
  assert.match(ok.what, /passed/);
  assert.match(ok.serious, /Informational/);
  const sum = explainAlert(wazuh({ id: '19005', level: 9, groups: ['sca'] }, { sca: { type: 'summary', policy: 'P', passed: '124', failed: '349', total_checks: '482', score: '26' } }));
  assert.match(sum.what, /26 %/);
  assert.match(sum.what, /349 of 482/);
});

test('rootkit scan flag is explained as a pattern match that can be a false alarm', () => {
  const e = explainAlert(wazuh({ id: '510', level: 7, groups: ['ossec', 'rootcheck'] }, { title: 'Trojaned version of file detected.', file: '/usr/bin/ls' }));
  assert.equal(e.kind, 'Rootkit scan');
  assert.match(e.what, /\/usr\/bin\/ls/);
  assert.match(e.serious, /false alarm/);
  assert.match(e.check, /checksum/);
});

test('software change names the package and version', () => {
  const e = explainAlert(wazuh({ id: '2902', level: 7, groups: ['syslog', 'dpkg', 'config_changed'] }, { dpkg_status: 'status installed', package: 'libbz2-1.0', version: '1.0.8-6ubuntu0.1' }));
  assert.equal(e.kind, 'Software change');
  assert.match(e.what, /libbz2-1\.0 1\.0\.8-6ubuntu0\.1/);
  assert.match(e.what, /installed/);
});

test('Windows sign-in failure: logon type and failure code from Microsoft tables; unknown codes stay codes', () => {
  const e = explainAlert(wazuh({ id: '60122', level: 5, groups: ['windows', 'windows_security', 'authentication_failed'] }, {
    win: { eventdata: { targetUserName: 'alice', logonType: '2', status: '0xc000006d', subStatus: '0xc000006a', ipAddress: '127.0.0.1' }, system: { eventID: '4625', computer: 'LAB-PC' } },
  }));
  assert.equal(e.kind, 'Failed sign-in');
  assert.match(e.what, /alice/);
  assert.match(e.what, /at the keyboard or screen/);
  assert.match(e.what, /wrong password/);
  const odd = explainAlert(wazuh({ id: '60122', level: 5, groups: ['authentication_failed'] }, { win: { eventdata: { status: '0xc000006d', subStatus: '0xc0000380', logonType: '99' } } }));
  assert.match(odd.what, /0xc0000380/);
  assert.doesNotMatch(odd.what, /keyboard|remote desktop/);
});

test('many failures in a row reads as password guessing; one success reads as normal', () => {
  const brute = explainAlert(wazuh({ id: '9751', level: 10, groups: ['dovecot', 'authentication_failures'] }, { srcip: '192.0.2.9', srcuser: 'bob' }));
  assert.equal(brute.kind, 'Repeated failed sign-ins');
  assert.match(brute.what, /guess/);
  assert.match(brute.what, /192\.0\.2\.9/);
  const ok = explainAlert(wazuh({ id: '5715', level: 3, groups: ['syslog', 'sshd', 'authentication_success'] }, { srcip: '192.0.2.9', dstuser: 'carol' }));
  assert.equal(ok.kind, 'Successful sign-in');
  assert.match(ok.serious, /Normal on its own/);
});

test('web scan, network IDS, anomaly detector and Wazuh housekeeping', () => {
  const web = explainAlert(wazuh({ id: '31151', level: 10, groups: ['web', 'accesslog', 'web_scan', 'recon'] }, { srcip: '192.0.2.7', url: '/admin.php' }));
  assert.equal(web.kind, 'Web scan');
  assert.match(web.what, /scanning/);
  const ids = explainAlert({ detector: 'suricata', rule_id: '2013504', rule_name: 'ET POLICY GNU/Linux APT User-Agent', severity: 3, raw: {} });
  assert.equal(ids.kind, 'Network intrusion detector');
  assert.match(ids.what, /ET POLICY/);
  const am = explainAlert({ detector: 'aminer', rule_id: 'NewMatchPathValueDetector', rule_name: 'New value', severity: null, raw: {} });
  assert.equal(am.kind, 'Anomaly detector');
  assert.match(am.serious, /no severity/);
  const hk = explainAlert(wazuh({ id: '502', level: 3, groups: ['ossec'], description: 'Wazuh server started.' }));
  assert.equal(hk.kind, 'Wazuh housekeeping');
});

test('seriousness follows the triage level classes (Wazuh >= 12 high, 7-11 medium)', () => {
  assert.match(explainAlert(wazuh({ id: '1', level: 12, groups: [] })).serious, /level 12 of 15.*high/);
  assert.match(explainAlert(wazuh({ id: '1', level: 7, groups: [] })).serious, /level 7 of 15.*medium/);
  assert.match(explainAlert(wazuh({ id: '1', level: 3, groups: [] })).serious, /level 3 of 15.*low/);
});

test('never invents: missing fields, no raw record and odd shapes give no "undefined" and a fallback', () => {
  const bare = explainAlert({ detector: 'wazuh', rule_id: '99999', rule_name: 'Something new.', severity: 4, raw: undefined });
  assert.equal(bare.kind, 'Wazuh rule');
  assert.match(bare.what, /99999/);
  for (const e of [bare, explainAlert(wazuh({ id: '510', groups: ['rootcheck'], level: 7 })), explainAlert(wazuh({ id: '60122', groups: ['authentication_failed'], level: 5 }, { win: 'x' }))]) {
    assert.doesNotMatch(all(e), /undefined|null|\[object/);
  }
});

test('the machine is a fact when the record names one', () => {
  const e = explainAlert(wazuh({ id: '502', level: 3, groups: ['ossec'] }));
  assert.deepEqual(e.facts.find((f) => f.label === 'Machine'), { label: 'Machine', value: 'lab-laptop' });
});

test('other Windows security events read as Windows events with the event id and the account', () => {
  const e = explainAlert(wazuh({ id: '67028', level: 3, groups: ['windows', ' WEF'], description: 'Special privileges assigned to new logon.' }, {
    win: { eventdata: { subjectUserName: 'dana' }, system: { eventID: '4672', computer: 'LAB-PC' } },
  }));
  assert.equal(e.kind, 'Windows event');
  assert.match(e.what, /^Windows recorded: Special privileges assigned to new logon \(event 4672\), account dana\.$/);
  assert.match(e.what, /event 4672/);
  assert.match(e.what, /dana/);
});

test('antivirus signature updates are housekeeping; sentences never end in a doubled period', () => {
  const av = explainAlert(wazuh({ id: '52507', level: 3, groups: ['clamd', 'freshclam', 'virus'], description: 'ClamAV database update' }));
  assert.equal(av.kind, 'Antivirus update');
  const am = explainAlert({ detector: 'aminer', rule_id: 'x', rule_name: 'AMiner: New event type.', severity: null, raw: {} });
  const ok = explainAlert(wazuh({ id: '5501', level: 3, groups: ['pam', 'authentication_success'], description: 'PAM: Login session opened.' }, { dstuser: 'root' }));
  for (const e of [av, am, ok]) assert.doesNotMatch(e.what, /\.\.|\.\)\./);
});
