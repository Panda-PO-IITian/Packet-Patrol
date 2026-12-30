import type { AttackGraphResponse } from '../types';

// Fictional reconstruction of the credential-compromise training scenario.
// All identifiers and event times belong to the exercise, never an operator session.
export const title = 'Credential Compromise & Customer Data Exposure';
export const reference = 'PP-2026-014';
export const ip = '198.51.100.45';
export const account = 'svc_db_replication';
export const actions = [
  'Suspend the replication account',
  'Block the external source IP',
  'Isolate the customer database',
];
export const impact = [
  'Pause replication and revoke the active session. Check for delayed backups before restoring access.',
  'Restrict the source at the gateway. Check for shared clients before applying the rule.',
  'Limit network access to the database. Customer-facing services could be interrupted.',
];
export const observations = [
  {
    time: '09:12',
    label: '14 failed logins',
    source: 'Identity gateway',
    detail:
      'Fourteen rejected sign-ins for ' +
      account +
      ' from ' +
      ip +
      ' within two minutes.',
  },
  {
    time: '09:14',
    label: 'Service account login',
    source: 'Authentication log',
    detail:
      'An interactive session was accepted from the same address. The account normally runs unattended.',
  },
  {
    time: '09:18',
    label: 'Bulk customer query',
    source: 'Database audit',
    detail:
      'The session queried 18,420 customer records outside the replication window. The audit log records reads, not delivery.',
  },
  {
    time: '09:21',
    label: 'Possible data transfer',
    source: 'Network monitoring',
    detail:
      'Outbound flow records are missing for this interval. Neither the transfer nor its destination can be verified.',
  },
];
export const techniques = [
  [
    'T1110',
    'Brute Force',
    'Repeated failures are consistent with attempted credential guessing. The exact method is unknown.',
  ],
  [
    'T1078',
    'Valid Accounts',
    'The identity provider accepted the service account credentials.',
  ],
  [
    'T1213',
    'Data from Information Repositories',
    'The session queried the customer database outside the expected schedule.',
  ],
];
export const graph: AttackGraphResponse = {
  incident_id: reference,
  attack_path_summary:
    'Three observed events lead to one open question. The database read is confirmed. External transfer is not.',
  nodes: observations.map((item, i) => ({
    id: String(i),
    type: 'default',
    position: { x: 50 + i * 380, y: 155 },
    data: {
      label: item.label,
      sublabel: [ip, account, '18,420 records', 'Egress logs missing'][i],
      is_direct_evidence: i < 3,
    },
  })),
  edges: [1, 2, 3].map((i) => ({
    id: 'edge-' + i,
    source: String(i - 1),
    target: String(i),
    animated: false,
    data: {
      relationship_type: i < 3 ? 'DIRECT_EVIDENCE' : 'DERIVED_RELATIONSHIP',
    },
  })),
};

export function download(name: string, data: string, type: string) {
  const href = URL.createObjectURL(new Blob([data], { type }));
  const link = document.createElement('a');
  link.href = href;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(href), 30000);
}

export function exportBundle() {
  const source = 'ipv4-addr--7d766742-7c4c-4fc5-a6bc-1cb7b82232a4';
  const created = '2026-12-09T09:21:00.000Z';
  const bundle = {
    type: 'bundle',
    id: 'bundle--' + crypto.randomUUID(),
    objects: [
      { type: 'ipv4-addr', spec_version: '2.1', id: source, value: ip },
      {
        type: 'observed-data',
        spec_version: '2.1',
        id: 'observed-data--b14a51dd-0037-4f58-a3db-96603f9e3689',
        created,
        modified: created,
        first_observed: '2026-12-09T09:12:00.000Z',
        last_observed: '2026-12-09T09:14:00.000Z',
        number_observed: 15,
        object_refs: [source],
        labels: ['training-only'],
      },
      {
        type: 'note',
        spec_version: '2.1',
        id: 'note--015439a7-1478-4d56-8b05-939beb54a02b',
        created,
        modified: created,
        abstract: 'Training case ' + reference,
        content:
          'Synthetic data only. ' + observations.map((x) => x.detail).join(' '),
        object_refs: [source],
      },
    ],
  };
  download(
    reference + '-training-stix.json',
    JSON.stringify(bundle, null, 2),
    'application/json',
  );
}
