import type { AttackGraphResponse } from '../types';

// Fictional reconstruction of the credential-compromise training scenario.
// All identifiers and event times belong to the exercise, never an operator session.
export const title = 'Credential Compromise & Customer Data Exposure';
export const reference = 'PP-2026-014';
export const ip = '198.51.100.45';
export const account = 'svc_db_replication';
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
