// "What this alert means" (wave J, 2026-12-10): a plain-language reading of one alert, built by fixed
// rules from the alert's own fields (Wazuh rule.groups, the rule id, the detector and the data the record
// carries). No model is involved, so the same alert always reads the same way and every word can be
// traced to a field. Missing fields are left out, never guessed. Alert text is untrusted: callers render
// the strings as text nodes only.

export interface ExplainInput {
  detector: string;
  rule_id: string | null;
  rule_name: string | null;
  severity: number | null;
  /** raw_alert as stored (absent for roles without read.raw) */
  raw: unknown;
}

export interface AlertExplanation {
  /** the family of alert, e.g. "Failed sign-in" */
  kind: string;
  /** what happened, in one or two sentences */
  what: string;
  /** how serious, from the detector's own level and the triage level classes */
  serious: string;
  /** what an analyst would check next */
  check: string;
  /** supporting fields shown as label / value pairs */
  facts: Array<{ label: string; value: string }>;
}

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : {});
const str = (v: unknown): string | null => {
  if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  if (typeof v !== 'string') return null;
  const t = v.trim();
  return t && t !== '-' ? t : null;
};
const at = (o: unknown, ...path: string[]): string | null => str(path.reduce<unknown>((cur, k) => obj(cur)[k], o));

// Windows logon types and NTSTATUS failure codes (Microsoft documentation of event 4625).
const LOGON_TYPES: Record<string, string> = {
  '2': 'at the keyboard or screen',
  '3': 'over the network',
  '4': 'by a scheduled task',
  '5': 'by a service',
  '7': 'when unlocking the screen',
  '8': 'over the network with a clear-text password',
  '10': 'over remote desktop',
  '11': 'with cached credentials',
};
const FAILURES: Record<string, string> = {
  '0xc000006d': 'a bad user name or password',
  '0xc000006a': 'a wrong password',
  '0xc0000064': 'a user name that does not exist',
  '0xc0000234': 'a locked-out account',
  '0xc0000072': 'a disabled account',
  '0xc0000071': 'an expired password',
  '0xc0000193': 'an expired account',
  '0xc000006f': 'a sign-in outside the allowed hours',
  '0xc0000070': 'a sign-in from a computer that is not allowed',
};

const WAZUH_HOUSEKEEPING = new Set(['501', '502', '503', '504', '505', '506', '591', '657']);

function levelLine(detector: string, severity: number | null, raw: Obj): string {
  if (detector === 'wazuh' && severity !== null) {
    const cls = severity >= 12 ? 'high' : severity >= 7 ? 'medium' : 'low';
    return `Wazuh level ${severity} of 15, which counts as ${cls} in triage (12 and up high, 7-11 medium).`;
  }
  if (detector === 'suricata' && severity !== null) {
    const cls = severity <= 1 ? 'high' : severity === 2 ? 'medium' : 'low';
    return `Suricata severity ${severity} (1 is the most severe), which counts as ${cls} in triage.`;
  }
  if (detector === 'sigma') {
    const lvl = at(raw, 'sigma', 'level');
    return lvl ? `Sigma rule level "${lvl}".` : 'The Sigma rule gives no level.';
  }
  return 'This detector reports no severity of its own.';
}

function who(raw: Obj): { user: string | null; from: string | null } {
  const ev = obj(obj(obj(raw.data).win).eventdata);
  const d = obj(raw.data);
  const user = str(ev.targetUserName) ?? str(d.dstuser) ?? str(d.srcuser);
  const from = str(ev.ipAddress) ?? str(d.srcip);
  return { user, from };
}

const by = (user: string | null, from: string | null) => `${user ? ` for user ${user}` : ''}${from ? ` from ${from}` : ''}`;

export function explainAlert(a: ExplainInput): AlertExplanation {
  const raw = obj(a.raw);
  const rule = obj(raw.rule);
  const groups = Array.isArray(rule.groups) ? rule.groups.map((g) => String(g).trim()) : [];
  const has = (...gs: string[]) => gs.some((g) => groups.includes(g));
  const data = obj(raw.data);
  const name = (a.rule_name ?? at(rule, 'description') ?? 'no rule name').replace(/\.+$/, '');
  const id = a.rule_id ?? at(rule, 'id') ?? '?';
  const level = levelLine(a.detector, a.severity, raw);
  const facts: AlertExplanation['facts'] = [];
  const machine = at(raw, 'agent', 'name');
  if (machine) facts.push({ label: 'Machine', value: machine });
  const fact = (label: string, value: string | null) => {
    if (value) facts.push({ label, value });
  };
  const out = (kind: string, what: string, note: string, check: string): AlertExplanation => ({ kind, what, serious: `${level} ${note}`.trim(), check, facts });

  if (a.detector === 'suricata')
    return out('Network intrusion detector', `Suricata saw network traffic that matches a known pattern: "${name}".`,
      'Signatures name a traffic pattern, not proof of harm; many are policy notices.', 'Look at the source and destination of the traffic and whether the pattern is expected on this network.');
  if (a.detector === 'aminer')
    return out('Anomaly detector', `AMiner saw log content that differs from what it learned as normal: ${name}.`,
      'It does not name an attack; it says "this is unusual here".', 'Read the log line and decide whether the new value is expected.');
  if (a.detector === 'sigma')
    return out('Sigma rule', `A community Sigma rule matched this log line: "${name}".`, '', 'Read the matched log line and the rule title.');

  if (has('sca')) {
    const sca = obj(data.sca);
    const policy = str(sca.policy);
    if (str(sca.type) === 'summary') {
      const score = str(sca.score), failed = str(sca.failed), total = str(sca.total_checks), passed = str(sca.passed);
      return out('Security settings scan summary',
        `Wazuh finished checking this machine's settings${policy ? ` against ${policy}` : ''}${score ? `: score ${score} %` : ''}${failed && total ? `, ${failed} of ${total} checks did not pass` : ''}${passed ? ` (${passed} passed)` : ''}.`,
        'A summary of configuration weaknesses, not an attack.', 'Open the failed checks of this machine to see which settings to tighten.');
    }
    const check = obj(sca.check);
    const title = str(check.title) ?? name;
    const result = str(check.result);
    fact('Why the benchmark asks for it', str(check.rationale));
    fact('How to fix it', str(check.remediation));
    const verdict = result === 'failed' ? 'did not pass' : result === 'passed' ? 'passed' : result ? `was "${result}"` : 'was checked';
    const note = result === 'failed' ? 'A setting is weaker than the benchmark recommends: a hardening gap, not an attack.'
      : 'Informational: nothing is wrong with this setting.';
    return out('Security settings check', `Wazuh checked a setting${policy ? ` against ${policy}` : ''}: "${title}" It ${verdict}.`, note,
      result === 'failed' ? 'Decide whether to change the setting; "How to fix it" gives the recommended value.' : 'Nothing to do.');
  }
  if (has('rootcheck')) {
    const file = str(data.file);
    const title = str(data.title) ?? name;
    return out('Rootkit scan', `Wazuh's rootkit scan flagged ${file ? `the file ${file}` : 'something on this machine'}: ${title.replace(/\.+$/, '')}.`,
      'The check matches generic text patterns inside programs, so false alarms happen; it is not proof of malware.',
      'Compare the file with its package checksum (Linux: dpkg --verify or rpm -V); a match means the file is the original.');
  }
  if (has('dpkg', 'yum', 'rpm', 'installed') || (has('config_changed') && data.package !== undefined)) {
    const pkg = str(data.package), ver = str(data.version), status = str(data.dpkg_status)?.replace(/^status\s+/, '') ?? null;
    return out('Software change', `Software changed on this machine${pkg ? `: package ${pkg}${ver ? ` ${ver}` : ''}` : ''}${status ? ` (${status})` : ''}.`,
      'Usually a routine or automatic update; it matters only if nobody planned it.', 'Check that it matches a planned or automatic update.');
  }
  if (has('authentication_failures') || (has('authentication_failed', 'invalid_login') && (a.severity ?? 0) >= 10)) {
    const w = who(raw);
    return out('Repeated failed sign-ins', `Many sign-ins failed in a short time${by(w.user, w.from)}: someone may be trying to guess a password (brute force).`,
      '', 'Check whether the same source keeps trying and whether a sign-in later succeeded.');
  }
  if (has('authentication_failed', 'invalid_login')) {
    const w = who(raw);
    const ev = obj(obj(data.win).eventdata);
    const how = LOGON_TYPES[str(ev.logonType) ?? ''];
    const status = str(ev.status)?.toLowerCase() ?? null, sub = str(ev.subStatus)?.toLowerCase() ?? null;
    const reason = (sub && FAILURES[sub]) ?? (status && FAILURES[status] ? `${FAILURES[status]}${sub ? ` (detail code ${sub})` : ''}` : status ? `failure code ${status}` : null);
    return out('Failed sign-in', `A sign-in failed${by(w.user, w.from)}${how ? ` ${how}` : ''}${reason ? `, because of ${reason}` : ''}.`,
      'One failure is usually a typo; many in a row are a warning sign.', 'Look for more failures from the same user or source, and for a success right after.');
  }
  if (has('authentication_success')) {
    const w = who(raw);
    return out('Successful sign-in', `A sign-in succeeded${by(w.user, w.from)}${name ? ` (${name})` : ''}.`,
      'Normal on its own; it matters after many failures or from an unusual source.', 'Check whether failed attempts came just before it.');
  }
  if (has('account_changed', 'group_changed', 'adduser', 'addgroup')) {
    const w = who(raw);
    return out('Account change', `A user account or group was changed${w.user ? `: ${w.user}` : ''} (${name}).`,
      'Can be normal admin work or an attacker keeping access.', 'Confirm that someone changed it on purpose.');
  }
  if (has('web_scan', 'recon') && has('web', 'accesslog')) {
    const from = str(data.srcip);
    return out('Web scan', `Many failed web requests came${from ? ` from ${from}` : ' from one address'}: someone may be scanning the site for weak spots.`,
      '', 'Check which addresses the source asked for and whether any request succeeded.');
  }
  if (has('web', 'accesslog', 'apache', 'appsec')) {
    const from = str(data.srcip), url = str(data.url);
    return out('Web request', `The web server logged a request worth a look${from ? ` from ${from}` : ''}${url ? ` for ${url}` : ''}: ${name}.`,
      'Error responses are common; patterns of them are what matter.', 'Look at the request in the log line and at other requests from the same source.');
  }
  if (has('ids') || has('suricata')) {
    return out('Network intrusion detector', `The network intrusion detector reported: ${name}.`, 'Signatures name a traffic pattern, not proof of harm.',
      'Look at the source and destination of the traffic.');
  }
  if (WAZUH_HOUSEKEEPING.has(id) || (has('ossec') && groups.length <= 2 && !has('rootcheck'))) {
    return out('Wazuh housekeeping', `Wazuh reported about itself: ${name}.`, 'Housekeeping, not a security event.', 'Nothing to do unless it happens unexpectedly.');
  }
  if (has('freshclam'))
    return out('Antivirus update', `The ClamAV antivirus updated its virus signatures: ${name}.`, 'Housekeeping, not a security event.', 'Nothing to do.');
  if (has('windows')) {
    const sys = obj(obj(data.win).system);
    const ev = obj(obj(data.win).eventdata);
    const user = str(ev.targetUserName) ?? str(ev.subjectUserName);
    const eventId = str(sys.eventID);
    return out('Windows event', `Windows recorded: ${name}${eventId ? ` (event ${eventId})` : ''}${user ? `, account ${user}` : ''}.`,
      'Routine Windows security logging unless it repeats or involves an unexpected account.', 'Check that the account and time are expected for this machine.');
  }
  return out('Wazuh rule', `Wazuh rule ${id} fired: ${name}.`, '', 'Read the log line and the raw alert for details.');
}
