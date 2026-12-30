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

const views = ['Case overview', 'Attack path', 'Response'] as const;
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
  const [iteration, restart] = useState(0);
  const result = choice === null ? null : choices[choice];
  function open(next: View) {
    setView(next);
    if (next !== 'Case overview') {
      analyze(true);
    }
    if (window.scrollY > 200) window.scrollTo(0, 0);
  }
  function reset() {
    analyze(false);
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
          </div>
          <h1>{title}</h1>
          <p>
            A service account signed in after 14 failed attempts. Minutes later,
            it read 18,420 customer records.
          </p>
          <nav aria-label="Case sections">
            {views.map((v, i) => {
              const Icon = [FileText, GitBranch, ShieldCheck][i];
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
                onClick={() => open('Response')}
              >
                Review response <ArrowRight />
              </button>
            </div>
            <p>{graph.attack_path_summary}</p>
            <DemoPath />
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
                  The suspicious session is still active. Choose one response to
                  see the impact on the service.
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
                <div role="status">
                  <h3>{result.title}</h3>
                  <p>{result.result}</p>
                  <div className="caseNote">
                    <CheckCircle2 />
                    <div>
                      <strong>Case takeaway</strong>
                      <p>
                        Restricting a compromised identity can limit further
                        access. Preserve the original logs and verify whether
                        any data left the network before reporting a transfer.
                      </p>
                    </div>
                  </div>
                </div>
                <div className="caseActions">
                  <button className="caseButton" onClick={() => decide(null)}>
                    Try another response
                  </button>
                  <button className="caseButton casePrimary" onClick={reset}>
                    <RotateCcw />
                    Restart case
                  </button>
                </div>
              </>
            )}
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
