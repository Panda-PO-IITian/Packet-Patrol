import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Shield,
  Sparkles,
  ArrowRight,
  RotateCcw,
  ChevronDown,
  Activity,
  CheckCircle2,
  GitBranch,
  ShieldCheck,
  AlertTriangle,
  Lock,
  Database,
  Search,
  FileText,
  HelpCircle,
} from 'lucide-react';
import { AttackGraph } from '../components/AttackGraph';
import { account, graph, ip, observations, reference, title } from './demoCase';
import './liveDemo.css';

function layoutForScreen(): 'column' | 'fold' | 'row' {
  return window.innerWidth < 800
    ? 'column'
    : window.innerWidth < 1740
      ? 'fold'
      : 'row';
}
function DemoPath() {
  const [layout, setLayout] = useState(layoutForScreen);
  React.useEffect(() => {
    const resize = () => setLayout(layoutForScreen());
    window.addEventListener('resize', resize);
    return () => window.removeEventListener('resize', resize);
  }, []);
  return <AttackGraph key={layout} graphData={graph} trainingLayout={layout} />;
}

const views = [
  'Case overview',
  'Attack path',
  'Evidence',
  'Response',
  'Recovery',
  'Report',
] as const;
type View = (typeof views)[number];
const choices = [
  {
    title: 'Suspend the account',
    icon: Lock,
    tradeoff: 'End the active session and pause replication.',
    result:
      'The simulated session ended. Check backup continuity and arrange a credential reset before restoring access.',
  },
  {
    title: 'Isolate the database',
    icon: Database,
    tradeoff: 'Restrict access, including customer-facing services.',
    result:
      'The database is isolated in the exercise. Coordinate recovery with the service owner and review other sessions using this identity.',
  },
  {
    title: 'Keep monitoring',
    icon: Activity,
    tradeoff: 'Keep replication running while collecting more evidence.',
    result:
      'The session remains active in the exercise. Further reads are possible. Escalate the risk and establish a deadline for containment.',
  },
];
const snapshot = `09:12 UTC | Identity gateway | 14 failures | 198.51.100.45
09:14 UTC | Auth log | interactive login | svc_db_replication
09:18 UTC | Database audit | 18,420 records read
09:21 UTC | Network monitor | outbound log gap`;
const expected =
  '43865ffae0dec201e321fdf0cc3685c6616301ff3c7fa9cd2d21f7a783ae8598';
const recovery = [
  [
    'Remove the cause',
    'Rotate the service credential, revoke old sessions and restrict sign-in to the replication service.',
  ],
  [
    'Validate the fix',
    'Confirm that the old credential fails and the replacement works only from the approved host.',
  ],
  [
    'Restore service',
    'Resume replication in stages and reconcile the customer database with the last trusted backup.',
  ],
  [
    'Monitor for recurrence',
    'Review the next replication run. Check for interactive logins and abnormal reads.',
  ],
  [
    'Record lessons learned',
    'Assign the logging gap to Network Operations and add an alert for interactive service account use.',
  ],
] as const;
const Evidence = () => (
  <section className="caseCard">
    <h2>
      <Activity />
      Event timeline
    </h2>
    <div className="caseEvents">
      {observations.map((event) => (
        <details key={event.time}>
          <summary>
            <time>{event.time}</time>
            <i />
            <span>
              <strong>{event.label}</strong>
              <small>{event.source}</small>
            </span>
            <ChevronDown size={16} />
          </summary>
          <p>{event.detail}</p>
        </details>
      ))}
    </div>
  </section>
);

export const LiveDemo: React.FC = () => {
  const [view, setView] = useState<View>('Case overview');
  const [triaged, analyze] = useState(false);

  const [choice, decide] = useState<number | null>(null);
  const [verified, verify] = useState(false);
  const [error, setError] = useState('');
  const [approved, approve] = useState(false);
  const [reviewed, review] = useState(false);
  const [steps, advance] = useState(0);
  const [closed, close] = useState(false);
  const [iteration, restart] = useState(0);
  const result = choice === null ? null : choices[choice];
  const contained = approved && (choice === 0 || choice === 1);
  const ready = contained && steps === recovery.length && reviewed;
  const phase = closed
    ? 'Closed'
    : ready
      ? 'Ready for closure'
      : contained
        ? 'Recovery'
        : result
          ? 'Containment'
          : triaged
            ? 'Analysis'
            : 'Detection';
  const nextStep: View = !verified
    ? 'Evidence'
    : !contained
      ? 'Response'
      : !ready
        ? 'Recovery'
        : 'Report';
  async function checkSnapshot() {
    try {
      const bytes = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(snapshot),
      );
      const match =
        Array.from(new Uint8Array(bytes), (b) =>
          b.toString(16).padStart(2, '0'),
        ).join('') === expected;
      verify(match);
      setError(
        match
          ? ''
          : 'Evidence differs from the exercise copy. Restart the case.',
      );
    } catch {
      setError(
        'Verification requires a secure browser connection. Open this demo over HTTPS.',
      );
    }
  }
  function open(next: View) {
    setView(next);
    if (next !== 'Case overview') {
      analyze(true);
    }
    if (window.scrollY > 200) window.scrollTo(0, 0);
  }
  function reset() {
    analyze(false);
    verify(false);
    setError('');
    approve(false);
    review(false);
    advance(0);
    close(false);
    decide(null);
    restart((n) => n + 1);
    open('Case overview');
  }
  const inspect = (
    <button
      className={'caseButton ' + (triaged ? 'casePrimary' : '')}
      onClick={() => open('Attack path')}
    >
      <Search />
      Investigate
      <ArrowRight />
    </button>
  );
  return (
    <div className="caseDemo">
      <header className="caseNav">
        <div className="caseWidth">
          <Link to="/" className="caseBrand">
            <span>
              <Shield />
            </span>
            PacketPatrol
          </Link>
          <span className="caseLabel">
            <span>Interactive </span>Demo
          </span>
          <Link to="/" className="caseHome">
            Overview
          </Link>
          <Link to="/login" className="caseButton casePrimary">
            Sign in <ArrowRight />
          </Link>
        </div>
      </header>
      <div className="caseIntro">
        <div className="caseWidth">
          <div className="caseMeta">
            <span>
              <AlertTriangle size={13} />
              Critical
            </span>
            <b>{reference}</b>
            <time>9 Dec 2026 · UTC</time>
            <strong className="casePhase">{phase}</strong>
          </div>
          <h1>{title}</h1>
          <p>
            A service account signed in after 14 failed attempts. Minutes later,
            it read 18,420 customer records.
          </p>
          <nav aria-label="Case sections">
            {views.map((v, i) => {
              const Icon = [
                FileText,
                GitBranch,
                Database,
                ShieldCheck,
                Activity,
                FileText,
              ][i];
              return (
                <button
                  key={v}
                  onClick={() => open(v)}
                  aria-current={v === view ? 'page' : undefined}
                >
                  <Icon />
                  {v}
                </button>
              );
            })}
            {triaged && (
              <button
                className="caseReset"
                aria-label="Reset demo"
                onClick={reset}
              >
                <RotateCcw />
                <span>Reset demo</span>
              </button>
            )}
          </nav>
        </div>
      </div>
      <div className="caseWidth caseBody" key={iteration}>
        {view === 'Case overview' && (
          <div className="caseColumns">
            <Evidence />
            <section className="caseCard caseBrief">
              <h2>
                <Sparkles />
                Incident triage
              </h2>
              {!triaged ? (
                <>
                  <h3>Was customer data taken?</h3>
                  <p>
                    Start with the sign-in records and database activity. Decide
                    what the evidence proves before you respond.
                  </p>
                  <dl>
                    <div>
                      <dt>Account</dt>
                      <dd>{account}</dd>
                    </div>
                    <div>
                      <dt>Source IP</dt>
                      <dd>{ip}</dd>
                    </div>
                    <div>
                      <dt>Asset</dt>
                      <dd>Customer database</dd>
                    </div>
                  </dl>
                </>
              ) : (
                <div role="status">
                  <h3>Likely credential compromise</h3>
                  <p>
                    This account normally runs unattended. An interactive login
                    followed by an unusually large query warrants immediate
                    review.
                  </p>
                  <div className="caseNote">
                    <CheckCircle2 />
                    <div>
                      <strong>Confirmed</strong>
                      <p>The database recorded a read of 18,420 records.</p>
                    </div>
                  </div>
                  <div className="caseNote uncertain">
                    <HelpCircle />
                    <div>
                      <strong>Unconfirmed</strong>
                      <p>
                        Missing outbound logs leave the transfer of data
                        unresolved.
                      </p>
                    </div>
                  </div>
                </div>
              )}
              <div className="caseActions">
                {!triaged ? (
                  <button
                    className="caseButton casePrimary"
                    onClick={() => analyze(true)}
                  >
                    <Sparkles />
                    Analyze (triage)
                  </button>
                ) : (
                  <span className="caseDone">
                    <CheckCircle2 />
                    Triage complete
                  </span>
                )}
                {inspect}
              </div>
            </section>
          </div>
        )}
        {view === 'Attack path' && (
          <section className="caseCard casePath">
            <div className="caseRow">
              <h2>
                <GitBranch />
                Attack path
              </h2>
              <button
                className="caseButton casePrimary"
                onClick={() => open('Evidence')}
              >
                Inspect evidence <ArrowRight />
              </button>
            </div>
            <p>{graph.attack_path_summary}</p>
            <DemoPath />
            <div className="caseMap">
              <strong>MITRE ATT&amp;CK · possible techniques</strong>
              <p>
                <b>T1078 · Valid Accounts</b> — An unusual interactive login
                succeeded with a service identity.
              </p>
              <p>
                <b>T1213 · Data from Information Repositories</b> — The session
                read customer records outside its usual window.
              </p>
            </div>
            <div className="caseNote uncertain">
              <HelpCircle />
              <div>
                <strong>What would resolve the gap?</strong>
                <p>
                  Compare the database session with outbound network records
                  from 09:18 to 09:21 UTC. A query alone cannot establish data
                  loss.
                </p>
              </div>
            </div>
          </section>
        )}
        {view === 'Evidence' && (
          <div className="caseColumns">
            <section className="caseCard">
              <h2>
                <Database />
                Evidence locker
              </h2>
              <h3>Preserve the activity log</h3>
              <p>
                The on-call analyst collected this read-only extract at 09:23
                UTC. Compare it with the fingerprint recorded for this exercise.
              </p>
              <pre className="caseLog">{snapshot}</pre>
              <details className="caseHash">
                <summary>Original SHA-256 fingerprint</summary>
                <code>{expected}</code>
              </details>
              <div className="caseActions">
                {verified ? (
                  <span className="caseDone" role="status">
                    <CheckCircle2 />
                    Fingerprint matches
                  </span>
                ) : (
                  <button
                    className="caseButton casePrimary"
                    onClick={checkSnapshot}
                  >
                    Verify evidence
                  </button>
                )}
              </div>
              {error && <p role="alert">{error}</p>}
            </section>
            <section className="caseCard caseBrief caseScope">
              <h2>
                <Search />
                Scope &amp; indicators
              </h2>
              <h3>One identity, one database</h3>
              <dl>
                <div>
                  <dt>Source address</dt>
                  <dd>{ip}</dd>
                </div>
                <div>
                  <dt>Account</dt>
                  <dd>{account}</dd>
                </div>
                <div>
                  <dt>Records read</dt>
                  <dd>18,420</dd>
                </div>
              </dl>
              <p>
                A matching fingerprint checks this copy against the demo
                baseline. It cannot establish what happened during the gap in
                network logs.
              </p>
              <div className="caseNote uncertain">
                <HelpCircle />
                <div>
                  <strong>Privacy review · 72-hour exercise</strong>
                  <p>
                    Security and privacy leads were alerted at 09:21 UTC on 9
                    Dec. Review possible customer impact by 12 Dec, 09:21 UTC.
                  </p>
                </div>
              </div>
              <div className="caseActions">
                <button
                  className="caseButton casePrimary"
                  onClick={() => open('Response')}
                >
                  Review response <ArrowRight />
                </button>
              </div>
            </section>
          </div>
        )}
        {view === 'Response' && (
          <section className="caseCard">
            <h2>
              <ShieldCheck />
              Response decision
            </h2>
            {!result ? (
              <>
                <h3>What would you do first?</h3>
                <p>
                  The suspicious session is still active. Select an action to
                  preview its impact before sending it for review.
                </p>
                <div className="caseChoices">
                  {choices.map(({ title, icon: Icon, tradeoff }, i) => (
                    <button key={title} onClick={() => decide(i)}>
                      <Icon />
                      <strong>{title}</strong>
                      <span>{tradeoff}</span>
                      <ArrowRight />
                    </button>
                  ))}
                </div>
              </>
            ) : (
              <>
                <h3>{result.title}</h3>
                <p>{result.tradeoff}</p>
                <div
                  className={'caseNote ' + (contained ? '' : 'uncertain')}
                  role="status"
                >
                  <ShieldCheck />
                  <div>
                    <strong>
                      {contained
                        ? 'SOC lead approved · simulation'
                        : approved
                          ? 'SOC lead requested a different action'
                          : verified
                            ? 'Awaiting simulated lead review'
                            : 'Preserve the log before approval'}
                    </strong>
                    <p>
                      {approved
                        ? steps >= 3
                          ? 'Service restored after validation. The original session remains revoked.'
                          : result.result
                        : verified
                          ? 'The simulated lead will check whether this proposal limits further access and what services it interrupts.'
                          : 'Verify the evidence copy first. Your proposal will stay here.'}
                    </p>
                  </div>
                </div>
                <div className="caseActions">
                  {!contained && (
                    <button
                      className="caseButton"
                      onClick={() => {
                        decide(null);
                        approve(false);
                      }}
                    >
                      Try another response
                    </button>
                  )}
                  {!verified ? (
                    <button
                      className="caseButton casePrimary"
                      onClick={() => open('Evidence')}
                    >
                      Inspect evidence
                    </button>
                  ) : !approved ? (
                    <button
                      className="caseButton casePrimary"
                      onClick={() => approve(true)}
                    >
                      Request lead review
                    </button>
                  ) : (
                    contained && (
                      <button
                        className="caseButton casePrimary"
                        onClick={() => open(ready ? 'Report' : 'Recovery')}
                      >
                        {ready ? 'View report' : 'Plan recovery'}
                        <ArrowRight />
                      </button>
                    )
                  )}
                </div>
              </>
            )}
          </section>
        )}
        {view === 'Recovery' && (
          <div className="caseColumns">
            <section className="caseCard">
              <h2>
                <Activity />
                Recovery checklist · {steps}/{recovery.length}
              </h2>
              <p>
                {contained
                  ? 'Walk through each simulated check in order.'
                  : 'Complete containment to start the recovery exercise.'}
              </p>
              <div className="caseSteps">
                {recovery.map(([label, detail], i) => (
                  <div key={label} className={i < steps ? 'complete' : ''}>
                    <strong>
                      {i < steps ? '✓' : i + 1} {label}
                    </strong>
                    <p>{detail}</p>
                    {contained && steps === i && (
                      <button
                        className="caseButton"
                        onClick={() => advance(i + 1)}
                      >
                        Simulate step {i + 1}
                        <ArrowRight />
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </section>
            <section className="caseCard">
              <h2>
                <ShieldCheck />
                Privacy &amp; impact review
              </h2>
              <h3>What should the team record?</h3>
              <p>
                Customer records were accessed. External transfer remains
                uncertain. Preserve both findings and refer the notification
                decision to the privacy lead.
              </p>
              <div className="caseNote uncertain">
                <HelpCircle />
                <div>
                  <strong>Exercise deadline · 12 Dec, 09:21 UTC</strong>
                  <p>
                    Keep the missing network logs open as a follow-up. This
                    exercise makes no legal determination.
                  </p>
                </div>
              </div>
              {reviewed ? (
                <strong className="caseDone">✓ Privacy handoff recorded</strong>
              ) : (
                <button className="caseButton" onClick={() => review(true)}>
                  Record privacy handoff
                </button>
              )}
              <div className="caseActions">
                <button
                  className="caseButton casePrimary"
                  onClick={() => open(!contained ? nextStep : 'Report')}
                >
                  {!contained ? 'Continue to ' + nextStep : 'Review report'}
                  <ArrowRight />
                </button>
              </div>
            </section>
          </div>
        )}
        {view === 'Report' && (
          <section className="caseCard caseReport">
            <div className="caseRow">
              <h2>
                <FileText />
                Incident report · {closed ? 'Final' : 'Draft'}
              </h2>
              <button className="caseButton" onClick={() => window.print()}>
                Print / Save PDF
              </button>
            </div>
            <h3>Likely credential compromise</h3>
            <p>
              A service account read 18,420 records. Outbound logs are missing,
              so external transfer remains unconfirmed.
            </p>
            <pre className="caseLog">{snapshot}</pre>
            <div className="caseSteps">
              {[
                [
                  'Evidence',
                  verified
                    ? 'SHA-256 matched the exercise baseline. ' + expected
                    : 'Verification pending',
                ],
                [
                  'Response',
                  !result
                    ? 'No action proposed'
                    : result.title +
                      ' · ' +
                      (!approved
                        ? 'Awaiting review'
                        : contained
                          ? 'Approved by simulated lead'
                          : 'Revision requested'),
                ],
                [
                  'Privacy review',
                  reviewed
                    ? 'Referred to privacy lead. Notification decision remains separate.'
                    : 'Handoff pending · review by 12 Dec, 09:21 UTC',
                ],
                [
                  'Recovery',
                  steps + ' of ' + recovery.length + ' steps complete',
                ],
                ...recovery.slice(0, steps),
              ].map(([label, detail]) => (
                <div key={label}>
                  <strong>{label}</strong>
                  <p>{detail}</p>
                </div>
              ))}
            </div>
            <div className="caseNote" role="status">
              <ShieldCheck />
              <div>
                <strong>
                  {closed
                    ? 'Exercise complete'
                    : ready
                      ? 'Ready for closure'
                      : 'Next step · ' + nextStep}
                </strong>
                <p>
                  {ready
                    ? 'Network Operations owns the logging follow-up. Reopen the investigation if new evidence emerges.'
                    : 'Finish verification, containment, recovery and the privacy handoff before closing the exercise.'}
                </p>
              </div>
            </div>
            <div className="caseActions">
              {!ready ? (
                <button
                  className="caseButton casePrimary"
                  onClick={() => open(nextStep)}
                >
                  Continue to {nextStep}
                </button>
              ) : closed ? (
                <button className="caseButton casePrimary" onClick={reset}>
                  Restart case
                </button>
              ) : (
                <button
                  className="caseButton casePrimary"
                  onClick={() => close(true)}
                >
                  Close incident
                </button>
              )}
            </div>
          </section>
        )}
        <footer>
          <ShieldCheck />
          Simulated case · No live systems or customer data are involved.
        </footer>
      </div>
    </div>
  );
};
export default LiveDemo;
