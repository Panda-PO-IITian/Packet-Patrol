import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Shield,
  Sparkles,
  Download,
  CheckCircle2,
  Clock,
  LayoutDashboard,
  List,
  GitBranch,
  FileText,
  HelpCircle,
  Zap,
  RotateCcw,
  ArrowRight,
  Archive,
  Activity,
  Lock,
  ShieldCheck,
  Menu,
  X,
  ChevronRight,
  AlertTriangle,
} from 'lucide-react';
import { AttackGraph } from '../components/AttackGraph';
import {
  account,
  actions,
  download,
  exportBundle,
  graph,
  impact,
  observations,
  reference,
  techniques,
  title,
} from './demoCase';
import './liveDemo.css';

const tabs = [
  'Overview',
  'Analysis',
  'NIST',
  'ATT&CK',
  'Attack Path',
  'Timeline',
  'Evidence',
  'Response',
  'Compliance',
  'Report',
] as const;
type Tab = (typeof tabs)[number];
type Decision = 'Pending' | 'Approved' | 'Rejected';
const reviewers = ['Maya Rao', 'Alex Chen'];
const timeLabel = () => new Date().toISOString().slice(11, 19) + ' UTC';
const initialLog = ['09:21 UTC · Case opened for review'];
const recommended =
  'Preserve the sign-in and database logs, restrict the session and request the missing network records.';
const finding =
  'A service account signed in after 14 failed attempts and read 18,420 customer records. An external transfer remains unconfirmed.';
const badge = (label: string, color = 'slate') => (
  <span className={'ppTag ' + color}>{label}</span>
);

function Panel({
  title,
  icon: Icon = Shield,
  children,
}: {
  title: string;
  icon?: typeof Shield;
  children: React.ReactNode;
}) {
  return (
    <section className="ppPanel">
      <h2>
        <Icon size={18} />
        {title}
      </h2>
      {children}
    </section>
  );
}

export const LiveDemo: React.FC = () => {
  const [session, reset] = useState(0);
  return <Exercise key={session} restart={() => reset((s) => s + 1)} />;
};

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

function Exercise({ restart }: { restart: () => void }) {
  const [tab, select] = useState<Tab>('Overview');
  const [evidenceIndex, focusRecord] = useState(0);
  const [stage, advance] = useState(0);
  const [owner, assign] = useState(reviewers[0]);
  const [decisions, decide] = useState<Decision[]>(
    actions.map(() => 'Pending'),
  );
  const [log, record] = useState(initialLog);
  const [closed, close] = useState(false);
  const [archived, archive] = useState(false);
  const [reviewed, review] = useState(false);
  const [menu, toggle] = useState(false);
  const [notice, notify] = useState('');
  const [confirm, ask] = useState<
    'Reset demo' | 'Close incident' | 'Archive case' | null
  >(null);
  const pending = decisions.filter((d) => d === 'Pending').length;
  const state = archived
    ? 'Archived'
    : closed
      ? 'Closed'
      : stage === 2
        ? 'Response planning'
        : stage
          ? 'Triaged'
          : 'New';
  const phase = closed
    ? 'Post-incident'
    : stage === 2
      ? 'Containment'
      : 'Detection & analysis';
  function logEvent(message: string) {
    record((prev) => [...prev, timeLabel() + ' · ' + message]);
    notify(message);
  }
  function go(next: Tab) {
    select(next);
    toggle(false);
    notify('');
    window.scrollTo({ top: 0 });
  }
  function run(level: 1 | 2) {
    if (closed) return;
    advance(Math.max(stage, level));
    go(level === 1 ? 'Analysis' : 'Attack Path');
    logEvent(
      level === 1
        ? 'Triage complete. Critical priority confirmed.'
        : 'Investigation complete. Three observations mapped and one evidence gap identified.',
    );
  }
  function resolve(index: number, value: Decision) {
    if (closed || decisions[index] !== 'Pending') return;
    decide((prev) => prev.map((d, i) => (i === index ? value : d)));
    logEvent(value + ' in simulation · ' + actions[index]);
  }
  function submit() {
    if (confirm === 'Reset demo') {
      restart();
      window.scrollTo({ top: 0 });
      return;
    }
    if (confirm === 'Archive case') {
      archive(true);
      logEvent('Training case archived.');
    }
    if (confirm === 'Close incident') {
      close(true);
      select('Report');
      logEvent('Training incident closed.');
    }
    ask(null);
  }
  const statusLines = actions.map((action, i) => action + ' — ' + decisions[i]);
  const report = [
    'PACKET PATROL / TRAINING ONLY',
    reference + ' · ' + title,
    'Lead: ' + owner,
    'Status: ' + state,
    'Assessment: ' + (stage ? finding : 'Triage pending.'),
    'Investigation: ' + (stage === 2 ? graph.attack_path_summary : 'Pending.'),
    'Notification review: ' + (reviewed ? 'Reviewed' : 'Pending'),
    '',
    ...observations.map(
      (o) => o.time + ' UTC · ' + o.source + ' · ' + o.detail,
    ),
    '',
    ...statusLines,
    '',
    'Exercise activity',
    ...log,
  ].join('\n');

  return (
    <div className="ppDemo">
      <header className="ppTop">
        <button
          className="ppMobile"
          aria-label={menu ? 'Close menu' : 'Open menu'}
          aria-expanded={menu}
          onClick={() => toggle(!menu)}
        >
          {menu ? <X /> : <Menu />}
        </button>
        <Link className="ppBrand" to="/">
          <span>
            <Shield size={21} />
          </span>
          <div>
            <strong>PACKETPATROL</strong>
            <small>Incident command</small>
          </div>
        </Link>
        {badge('SOC lead demo', 'purple')}
        <div className="ppSpace" />
        <button
          className="ppBtn amber ppDesktop"
          onClick={() => go('Response')}
        >
          <Lock />
          {pending} pending approvals
        </button>
        <button className="ppBtn" onClick={() => ask('Reset demo')}>
          <RotateCcw />
          Reset demo
        </button>
        <Link className="ppBtn primary" to="/login">
          Sign in <ArrowRight />
        </Link>
      </header>
      <div className="ppShell">
        <aside className={menu ? 'expanded' : ''}>
          <div className="ppPerson">
            <b>
              {owner
                .split(' ')
                .map((n) => n[0])
                .join('')}
            </b>
            <div>
              <strong>{owner}</strong>
              <small>SOC lead · Training</small>
            </div>
          </div>
          <small>Operations</small>
          <button
            onClick={() => go('Overview')}
            className={tab === 'Overview' ? 'current' : ''}
          >
            <LayoutDashboard />
            Incident overview
          </button>
          <button
            onClick={() => go('Analysis')}
            className={tab === 'Analysis' ? 'current' : ''}
          >
            <List />
            Analysis
          </button>
          <button
            onClick={() => go('Compliance')}
            className={tab === 'Compliance' ? 'current' : ''}
          >
            <Clock />
            72-hour clock
          </button>
          <small>Intelligence &amp; audit</small>
          <button
            onClick={() => go('Attack Path')}
            className={tab === 'Attack Path' ? 'current' : ''}
          >
            <GitBranch />
            Attack path
          </button>
          <button
            onClick={() => go('Timeline')}
            className={tab === 'Timeline' ? 'current' : ''}
          >
            <Activity />
            Audit chronology
          </button>
          <button
            onClick={() => go('Evidence')}
            className={tab === 'Evidence' ? 'current' : ''}
          >
            <FileText />
            Evidence
          </button>
          <small>Lead authority</small>
          <button
            className={tab === 'Response' ? 'current' : 'ppApprovals'}
            onClick={() => go('Response')}
          >
            <Lock />
            Approvals <b>{pending}</b>
          </button>
          <button
            onClick={() => go('Report')}
            className={tab === 'Report' ? 'current' : ''}
          >
            <Download />
            Case report
          </button>
          <div className="ppTraining">
            <strong>Scenario 01</strong>
            <p>
              Investigate the login, review containment requests and export your
              findings.
            </p>
          </div>
          <Link to="/">← Back to overview</Link>
        </aside>
        <div className="ppCase">
          <div className="ppHint">
            <ShieldCheck size={16} /> Interactive demo · Synthetic records and
            local actions only. Reload to reset.
          </div>
          <section className="ppPanel ppHead">
            <small>Incident ref &nbsp; • &nbsp; {reference}</small>
            <h1>{title}</h1>
            <div className="ppActions">
              {!closed && (
                <>
                  <button className="ppBtn blue" onClick={() => run(1)}>
                    <Sparkles />
                    Analyze (triage)
                  </button>
                  <button className="ppBtn purple" onClick={() => run(2)}>
                    <Shield />
                    Investigate
                  </button>
                </>
              )}
              <button className="ppBtn indigo" onClick={exportBundle}>
                <Download />
                Export STIX 2.1
              </button>
              {!closed ? (
                <button
                  className="ppBtn green"
                  onClick={() => ask('Close incident')}
                >
                  <CheckCircle2 />
                  Close incident
                </button>
              ) : (
                <button
                  className="ppBtn green"
                  onClick={() => {
                    close(false);
                    archive(false);
                    logEvent('Training case reopened.');
                  }}
                >
                  Reopen incident
                </button>
              )}
              {!archived ? (
                <button className="ppBtn" onClick={() => ask('Archive case')}>
                  <Archive />
                  Archive case
                </button>
              ) : (
                <button
                  className="ppBtn"
                  onClick={() => {
                    archive(false);
                    logEvent('Training case restored.');
                  }}
                >
                  Restore case
                </button>
              )}
            </div>
            <div className="ppMeta">
              {badge('Severity · Critical', 'red')}
              {badge('Score · ' + (stage ? '10.0' : '9.5') + '/10')}
              {badge('State · ' + state, 'purple')}
              {badge('IR phase · ' + phase, 'indigo')}
              <label className="ppTag">
                Assignee{' '}
                <select
                  aria-label="Assignee"
                  value={owner}
                  disabled={closed}
                  onChange={(e) => {
                    assign(e.target.value);
                    logEvent('Assigned to ' + e.target.value);
                  }}
                >
                  {reviewers.map((n) => (
                    <option key={n}>{n}</option>
                  ))}
                </select>
              </label>
              {badge(
                closed ? 'Clock stopped' : 'Exercise clock · 71 h 39 m left',
                'amber',
              )}
              {badge('Engine · Simulation', 'green')}
            </div>
          </section>
          <nav aria-label="Incident sections">
            {tabs.map((t) => (
              <button
                key={t}
                aria-current={t === tab ? 'page' : undefined}
                onClick={() => go(t)}
              >
                {t}
              </button>
            ))}
          </nav>
          {notice && (
            <div role="status" className="ppNotice">
              <CheckCircle2 size={16} />
              {notice}
            </div>
          )}
          {tab === 'Overview' && (
            <div className="ppGrid">
              <Panel title="What happened">
                <p className="ppCode">{finding}</p>
                <p className="ppCode">
                  9 Dec 2026 · 09:21 UTC
                  <br />
                  Credential compromise · Customer database
                </p>
              </Panel>
              <Panel title="What we know (direct evidence)" icon={CheckCircle2}>
                <ul>
                  {observations.slice(0, 3).map((o) => (
                    <li key={o.time}>
                      <b>{o.time}</b> · {o.detail}
                    </li>
                  ))}
                </ul>
              </Panel>
              <Panel title="What we don’t know" icon={HelpCircle}>
                <p>{observations[3].detail}</p>
                <p>
                  Was the login part of an authorized maintenance task? Who
                  controlled the session?
                </p>
                <button className="ppLink" onClick={() => go('Evidence')}>
                  Review the logs <ChevronRight />
                </button>
              </Panel>
              <Panel title="What to do next" icon={Zap}>
                <p>{recommended}</p>
                {statusLines.map((s) => (
                  <p key={s}>{s}</p>
                ))}
                <button className="ppLink" onClick={() => go('Response')}>
                  Review response <ChevronRight />
                </button>
              </Panel>
            </div>
          )}
          {tab === 'Analysis' && (
            <Panel title="Triage assessment" icon={Sparkles}>
              {stage ? (
                <>
                  <p>{finding}</p>
                  <p>
                    <b>Why critical?</b> A privileged session accessed a large
                    customer dataset. The volume and interactive login make this
                    urgent even without evidence of an external transfer.
                  </p>
                  <p>
                    <b>Recommended response</b> · {recommended}
                  </p>
                  {!closed && (
                    <button className="ppBtn purple" onClick={() => run(2)}>
                      Investigate attack path <ArrowRight />
                    </button>
                  )}
                </>
              ) : (
                <p>
                  Select Analyze (triage) to assess the authentication and
                  database evidence.
                </p>
              )}
            </Panel>
          )}
          {tab === 'NIST' && (
            <Panel title="Incident response phases">
              {[
                'Preparation — Review account policies and logging coverage.',
                'Detection and analysis — Correlate the sign-in with database reads.',
                'Containment and recovery — Review each proposed action and verify service continuity.',
                'Post-incident — Document the missing flow records and assign follow-up.',
              ].map((s, i) => (
                <p className="ppCode" key={s}>
                  {i === (closed ? 3 : stage === 2 ? 2 : 1) &&
                    badge('Current', 'blue')}{' '}
                  {s}
                </p>
              ))}
            </Panel>
          )}
          {tab === 'ATT&CK' && (
            <Panel title="ATT&CK technique mapping" icon={GitBranch}>
              <p>
                These mappings describe possible behavior. They do not establish
                attribution.
              </p>
              {techniques.map(([id, name, reason]) => (
                <div className="ppItem" key={id}>
                  {badge(id, 'blue')} <b>{name}</b>
                  <p>{reason}</p>
                </div>
              ))}
            </Panel>
          )}
          {tab === 'Attack Path' && (
            <section className="ppPanel">
              <h2>
                <GitBranch size={18} />
                Attack path{' '}
                {badge(stage === 2 ? 'Investigated' : 'Case preview', 'purple')}
              </h2>
              <p>{graph.attack_path_summary}</p>
              <DemoPath />
              <div className="ppSteps">
                {observations.map((o, i) => (
                  <button
                    key={o.time}
                    onClick={() => {
                      focusRecord(i);
                      go('Evidence');
                    }}
                  >
                    <b>{o.time} UTC</b>
                    {o.label}
                  </button>
                ))}
              </div>
              {stage === 2 && (
                <p>
                  <b>Next evidence request</b> · Correlate gateway flow logs
                  with the session ID before classifying this as data loss.
                </p>
              )}
            </section>
          )}
          {tab === 'Evidence' && (
            <Panel title="Evidence register" icon={FileText}>
              <p>
                Open an event to inspect the sample record. All times are UTC.
              </p>
              {observations.map((o, i) => (
                <details
                  key={o.time}
                  className="ppItem"
                  open={i === evidenceIndex}
                >
                  <summary>
                    {o.time} · {o.source}{' '}
                    {badge(
                      i === 3 ? 'Missing' : 'Observed',
                      i === 3 ? 'purple' : 'green',
                    )}
                  </summary>
                  <p>{o.detail}</p>
                  <p className="ppCode">
                    Case {reference} / Record 0{i + 1} / {account}
                  </p>
                </details>
              ))}
            </Panel>
          )}
          {tab === 'Timeline' && (
            <Panel title="Incident timeline" icon={Activity}>
              <small>9 December 2026 · Sample evidence</small>
              {observations.map((o) => (
                <p className="ppItem" key={o.time}>
                  <b>{o.time} UTC</b> · {o.label}
                </p>
              ))}
              <small>Exercise activity · This session</small>
              {log.map((line, i) => (
                <p key={i}>{line}</p>
              ))}
            </Panel>
          )}
          {tab === 'Response' && (
            <Panel title="Dual-control approvals" icon={Lock}>
              <p>
                The simulated analyst has requested containment. Review each
                request as the lead. Decisions are recorded only in this
                exercise.
              </p>
              {actions.map((action, i) => (
                <div className="ppItem" key={action}>
                  <b>{action}</b>
                  <p>{impact[i]}</p>
                  {decisions[i] === 'Pending' && !closed ? (
                    <div className="ppActions">
                      <button
                        className="ppBtn green"
                        onClick={() => resolve(i, 'Approved')}
                      >
                        Approve
                      </button>
                      <button
                        className="ppBtn red"
                        onClick={() => resolve(i, 'Rejected')}
                      >
                        Reject
                      </button>
                    </div>
                  ) : (
                    badge(
                      decisions[i],
                      decisions[i] === 'Approved' ? 'green' : 'slate',
                    )
                  )}
                </div>
              ))}
            </Panel>
          )}
          {tab === 'Compliance' && (
            <Panel title="Notification review" icon={Clock}>
              <p className="ppCode">
                Simulated 72-hour window · 9 Dec 2026 09:00 to 12 Dec 2026 09:00
                UTC
                <br />
                Exercise time fixed at 09:21 UTC
              </p>
              <p>
                Document the customer data accessed and the missing network
                evidence. Escalate the notification decision to the privacy
                team.
              </p>
              <label>
                <input
                  type="checkbox"
                  checked={reviewed}
                  disabled={closed}
                  onChange={(e) => {
                    review(e.target.checked);
                    logEvent(
                      e.target.checked
                        ? 'Notification review recorded.'
                        : 'Notification review reopened.',
                    );
                  }}
                />{' '}
                I reviewed the evidence gaps and deadline.
              </label>
            </Panel>
          )}
          {tab === 'Report' && (
            <Panel title="Incident report" icon={FileText}>
              <button
                className="ppBtn blue"
                onClick={() =>
                  download(reference + '-report.txt', report, 'text/plain')
                }
              >
                <Download />
                Download report
              </button>
              <pre className="ppCode">{report}</pre>
            </Panel>
          )}
        </div>
      </div>
      {confirm && (
        <dialog
          ref={(el) => {
            if (el && !el.open) el.showModal();
          }}
          onCancel={() => ask(null)}
          className="ppPanel"
        >
          <h2>
            <AlertTriangle size={18} />
            {confirm}?
          </h2>
          <p>
            {confirm === 'Reset demo'
              ? 'This clears your decisions and restarts the training case.'
              : confirm === 'Archive case' && !closed
                ? 'Close this incident before archiving it.'
                : confirm === 'Close incident'
                  ? pending +
                    ' requests are pending. Closing pauses further decisions until you reopen this demo case.'
                  : 'You can restore the training case from this page.'}
          </p>
          <div className="ppActions">
            <button className="ppBtn" onClick={() => ask(null)}>
              Cancel
            </button>
            {confirm === 'Archive case' && !closed ? (
              <button
                className="ppBtn primary"
                onClick={() => ask('Close incident')}
              >
                Review closure
              </button>
            ) : (
              <button className="ppBtn primary" onClick={submit}>
                Confirm
              </button>
            )}
          </div>
        </dialog>
      )}
    </div>
  );
}
export default LiveDemo;
