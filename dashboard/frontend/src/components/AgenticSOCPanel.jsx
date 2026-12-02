import { useState } from 'react';

const API = 'http://127.0.0.1:8001/api';

const QUICK_SCENARIOS = [
  { key: 'port_scan', label: 'Port Scan (T1046)' },
  { key: 'lateral_movement', label: 'Lateral Sweep (T1021)' },
  { key: 'conflicting_signal', label: 'Conflicting ML Signal' },
  { key: 'benign_health', label: 'Benign Health Poll' },
];

const QUICK_PROMPTS = [
  'Investigate suspicious activity on 10.0.1.10 and contain if high risk',
  'Check victim-user 10.0.5.10 for lateral movement',
  'block it',
];

const DEMO_STEPS = [
  {
    id: 'demo1',
    shortLabel: '1. Ambiguous Input',
    title: 'Demo 1: Requirement Understanding (Ambiguous Input)',
    note: 'Sent "block it" with no target — Expected behavior: Triage Agent pauses and asks you which node/IP to investigate.',
    run: async (sendPrompt) => {
      await sendPrompt('block it');
    },
  },
  {
    id: 'demo2',
    shortLabel: '2. Port Scan + HITL',
    title: 'Demo 2: Port Scan + RAG + HITL Gate',
    note: 'Injected T1046 Port Scan on 10.0.1.10 and ran all 3 agents — click Approve, Downgrade to Watch, or Reject below.',
    run: async (sendPrompt, injectScenario) => {
      await injectScenario('port_scan');
      await sendPrompt('Investigate suspicious activity on 10.0.1.10 and contain if high risk');
    },
  },
  {
    id: 'demo3',
    shortLabel: '3. Conflicting Signal',
    title: 'Demo 3: Conflicting ML Signals (GNN vs CNN)',
    note: 'Injected high GNN (0.82) + low CNN (0.12) on victim-user — agent refuses to auto-block and requests HITL review.',
    run: async (sendPrompt, injectScenario) => {
      await injectScenario('conflicting_signal');
      await sendPrompt('Check victim-user 10.0.5.10 for lateral movement');
    },
  },
];

function cleanText(text) {
  if (!text) return '';
  return text.replace(/\*\*/g, '').replace(/`/g, '');
}

const AGENT_COLORS = {
  'Triage & Planner Agent': '#60a5fa',
  'Threat Intel & Forensics Agent': '#c084fc',
  'Response & Compliance Agent': '#34d399',
};

export default function AgenticSOCPanel({ onStateSync }) {
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [sessionId, setSessionId] = useState(null);
  const [result, setResult] = useState(null);
  const [pepFailure, setPepFailure] = useState(false);
  const [feedback, setFeedback] = useState('');
  const [demoNote, setDemoNote] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  const injectScenario = async (key) => {
    try {
      await fetch(`${API}/scenarios/inject`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario_key: key }),
      });
      if (onStateSync) onStateSync();
    } catch (e) {
      console.error(e);
    }
  };

  const togglePepFailure = async () => {
    const next = !pepFailure;
    setPepFailure(next);
    try {
      await fetch(`${API}/simulator/pep-failure`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: next }),
      });
    } catch (e) {
      console.error(e);
    }
  };

  const sendPrompt = async (promptText) => {
    const text = (promptText ?? input).trim();
    if (!text || loading) return;
    setLoading(true);
    setErrorMsg('');
    try {
      const res = await fetch(`${API}/agent/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: text, session_id: sessionId }),
      });
      if (!res.ok) throw new Error(`Backend returned ${res.status}`);
      const data = await res.json();
      setSessionId(data.session_id);
      setResult(data);
      setInput('');
      if (onStateSync) onStateSync();
    } catch (e) {
      console.error(e);
      setErrorMsg(`Request failed: ${e.message}`);
    } finally {
      setLoading(false);
    }
  };

  const submitHitl = async (decision, overrideFeedback) => {
    if (!sessionId || loading) return;
    setLoading(true);
    try {
      const res = await fetch(`${API}/agent/hitl`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          session_id: sessionId,
          decision,
          feedback: overrideFeedback ?? feedback,
        }),
      });
      const data = await res.json();
      setResult(data);
      setFeedback('');
      if (onStateSync) onStateSync();
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  const runDemo = async (step) => {
    setDemoNote(`${step.title} — ${step.note}`);
    await step.run(sendPrompt, injectScenario);
  };

  return (
    <div
      className="card"
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: '0.6rem',
        padding: '0.8rem',
        height: '100%',
        minHeight: 0,
        overflow: 'hidden',
      }}
    >
      {/* Header + Demo + Failure Toggle */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap', flexShrink: 0 }}>
        <span style={{ fontSize: '0.76rem', fontWeight: 700, color: 'var(--text-1)', letterSpacing: '0.02em' }}>
          MULTI-AGENT SOC COPILOT (LangGraph · Groq Llama 3.3 · RAG)
        </span>
        <div style={{ display: 'flex', gap: '0.35rem', alignItems: 'center', flexWrap: 'wrap' }}>
          {DEMO_STEPS.map((step) => (
            <button
              key={step.id}
              onClick={() => runDemo(step)}
              disabled={loading}
              title={step.note}
              style={{
                fontSize: '0.64rem',
                fontWeight: 600,
                padding: '0.22rem 0.5rem',
                borderRadius: '4px',
                border: '1px solid rgba(16,185,129,0.45)',
                background: 'rgba(16,185,129,0.14)',
                color: 'var(--green)',
                cursor: 'pointer',
              }}
            >
              ▶ {step.shortLabel}
            </button>
          ))}
          <button
            onClick={togglePepFailure}
            style={{
              fontSize: '0.65rem',
              padding: '0.24rem 0.5rem',
              borderRadius: '4px',
              border: '1px solid var(--border)',
              background: pepFailure ? 'rgba(239,68,68,0.2)' : 'transparent',
              color: pepFailure ? 'var(--red)' : 'var(--text-2)',
              cursor: 'pointer',
            }}
          >
            {pepFailure ? 'PEP Failure: ON' : 'PEP Failure: OFF'}
          </button>
        </div>
      </div>

      {/* Quick Scenario Injection + Quick Prompts */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', flexShrink: 0 }}>
        {QUICK_SCENARIOS.map((sc) => (
          <button
            key={sc.key}
            onClick={() => injectScenario(sc.key)}
            style={{
              fontSize: '0.64rem',
              padding: '0.2rem 0.48rem',
              borderRadius: '4px',
              border: '1px solid rgba(59,130,246,0.35)',
              background: 'rgba(59,130,246,0.1)',
              color: 'var(--blue)',
              cursor: 'pointer',
            }}
          >
            + {sc.label}
          </button>
        ))}
        {QUICK_PROMPTS.map((q) => (
          <button
            key={q}
            onClick={() => sendPrompt(q)}
            style={{
              fontSize: '0.64rem',
              padding: '0.2rem 0.48rem',
              borderRadius: '4px',
              border: '1px solid var(--border)',
              background: 'rgba(255,255,255,0.04)',
              color: 'var(--text-2)',
              cursor: 'pointer',
            }}
          >
            Ask: &ldquo;{q.length > 28 ? `${q.slice(0, 28)}...` : q}&rdquo;
          </button>
        ))}
      </div>

      {/* Scrollable Output Area */}
      <div style={{ flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '0.6rem', minHeight: 0, paddingRight: '0.2rem' }}>
        {errorMsg && (
          <div style={{ fontSize: '0.72rem', color: 'var(--red)', padding: '0.5rem', borderRadius: '6px', background: 'rgba(239,68,68,0.12)', border: '1px solid rgba(239,68,68,0.4)' }}>
            {errorMsg}
          </div>
        )}
        {demoNote && (
          <div style={{ fontSize: '0.7rem', color: 'var(--green)', padding: '0.45rem 0.6rem', borderRadius: '6px', background: 'rgba(16,185,129,0.1)', border: '1px solid rgba(16,185,129,0.3)' }}>
            {demoNote}
          </div>
        )}
        {!result && (
          <div style={{ fontSize: '0.74rem', color: 'var(--text-2)', padding: '0.6rem', borderRadius: '6px', background: 'rgba(255,255,255,0.02)', border: '1px dashed var(--border)' }}>
            Click <strong>▶ Run Demo 1</strong> for a guided walkthrough, or inject a scenario above and ask the Multi-Agent Copilot to investigate.
          </div>
        )}

        {/* Executive Summary Card */}
        {result?.final_response && (
          <div
            style={{
              padding: '0.65rem 0.75rem',
              borderRadius: '8px',
              background: result.clarification_needed
                ? 'rgba(245,158,11,0.12)'
                : result.hitl_status === 'pending'
                ? 'rgba(239,68,68,0.12)'
                : 'rgba(16,185,129,0.1)',
              border: '1px solid var(--border)',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.3rem' }}>
              <span style={{ fontSize: '0.66rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.05em', color: result.clarification_needed ? 'var(--amber)' : result.hitl_status === 'pending' ? 'var(--red)' : 'var(--green)' }}>
                {result.clarification_needed
                  ? 'Clarification Needed'
                  : result.hitl_status === 'pending'
                  ? 'Human-in-the-Loop Approval Required'
                  : 'Agentic Response'}
              </span>
              {result.proposed_action?.action && !result.clarification_needed && (
                <span style={{ fontSize: '0.64rem', fontWeight: 700, padding: '0.12rem 0.45rem', borderRadius: '999px', background: 'rgba(255,255,255,0.08)', color: 'var(--text-1)' }}>
                  {result.proposed_action.action.toUpperCase()} · {result.proposed_action.ip}
                </span>
              )}
            </div>
            <div style={{ fontSize: '0.76rem', lineHeight: 1.5, color: 'var(--text-1)', whiteSpace: 'pre-line' }}>
              {cleanText(result.final_response)}
            </div>
            {result.report_path && (
              <div style={{ marginTop: '0.35rem', fontSize: '0.66rem', color: 'var(--blue)' }}>
                Incident Report saved: <code>{result.report_path}</code>
              </div>
            )}
          </div>
        )}

        {/* HITL Controls */}
        {result?.hitl_required && result?.hitl_status === 'pending' && (
          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              gap: '0.4rem',
              alignItems: 'center',
              padding: '0.5rem',
              borderRadius: '8px',
              border: '1px solid rgba(239,68,68,0.4)',
              background: 'rgba(239,68,68,0.08)',
            }}
          >
            <input
              type="text"
              placeholder="Optional feedback or 'watch'..."
              value={feedback}
              onChange={(e) => setFeedback(e.target.value)}
              style={{
                flex: 1,
                minWidth: '140px',
                fontSize: '0.7rem',
                padding: '0.32rem 0.5rem',
                borderRadius: '4px',
                border: '1px solid var(--border)',
                background: 'var(--bg-1)',
                color: 'var(--text-1)',
              }}
            />
            <button onClick={() => submitHitl('approved')} style={{ fontSize: '0.68rem', fontWeight: 600, padding: '0.32rem 0.65rem', background: 'var(--red)', color: '#fff', border: 'none', borderRadius: '4px', cursor: 'pointer' }}>
              Approve
            </button>
            <button onClick={() => submitHitl('modified', 'watch')} style={{ fontSize: '0.68rem', fontWeight: 600, padding: '0.32rem 0.65rem', background: 'var(--amber)', color: '#000', border: 'none', borderRadius: '4px', cursor: 'pointer' }}>
              Downgrade to Watch
            </button>
            <button onClick={() => submitHitl('rejected')} style={{ fontSize: '0.68rem', padding: '0.32rem 0.65rem', background: 'transparent', color: 'var(--text-2)', border: '1px solid var(--border)', borderRadius: '4px', cursor: 'pointer' }}>
              Reject
            </button>
          </div>
        )}

        {/* Dynamic Execution Plan */}
        {result?.plan?.length > 0 && (
          <div style={{ padding: '0.5rem 0.6rem', borderRadius: '6px', background: 'rgba(255,255,255,0.02)', border: '1px solid var(--border)' }}>
            <div style={{ fontSize: '0.65rem', fontWeight: 700, color: 'var(--text-2)', marginBottom: '0.3rem', letterSpacing: '0.04em' }}>
              DYNAMIC EXECUTION PLAN
            </div>
            {result.plan.map((p) => (
              <div key={p.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.69rem', padding: '0.2rem 0', borderBottom: '1px dashed rgba(255,255,255,0.06)' }}>
                <span>
                  {p.id}. {p.step} <span style={{ color: 'var(--text-2)', fontSize: '0.64rem' }}>({p.owner})</span>
                </span>
                <span style={{ fontSize: '0.62rem', fontWeight: 700, padding: '0.1rem 0.4rem', borderRadius: '4px', background: 'rgba(255,255,255,0.05)', color: p.status === 'done' ? 'var(--green)' : p.status === 'adapted' ? 'var(--amber)' : 'var(--blue)' }}>
                  {p.status.toUpperCase()}
                </span>
              </div>
            ))}
          </div>
        )}

        {/* RAG Citations as Pills */}
        {result?.rag_citations?.length > 0 && (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.3rem', alignItems: 'center' }}>
            <span style={{ fontSize: '0.65rem', fontWeight: 700, color: 'var(--text-2)' }}>RAG Sources:</span>
            {result.rag_citations.map((c, idx) => (
              <span
                key={idx}
                style={{
                  fontSize: '0.63rem',
                  padding: '0.15rem 0.45rem',
                  borderRadius: '999px',
                  background: 'rgba(59,130,246,0.12)',
                  border: '1px solid rgba(59,130,246,0.3)',
                  color: 'var(--blue)',
                }}
              >
                {c.replace(/^\[|\]$/g, '')}
              </span>
            ))}
          </div>
        )}

        {/* Agent Collaboration Trace */}
        {result?.agent_trace?.length > 0 && (
          <div style={{ padding: '0.5rem 0.6rem', borderRadius: '6px', background: 'rgba(255,255,255,0.02)', border: '1px solid var(--border)' }}>
            <div style={{ fontSize: '0.65rem', fontWeight: 700, color: 'var(--text-2)', marginBottom: '0.3rem', letterSpacing: '0.04em' }}>
              AGENT COLLABORATION TRACE
            </div>
            {result.agent_trace.map((t, i) => (
              <div key={i} style={{ fontSize: '0.67rem', marginBottom: '0.3rem', lineHeight: 1.4, color: 'var(--text-2)' }}>
                <span style={{ fontWeight: 700, color: AGENT_COLORS[t.agent] || 'var(--text-1)' }}>{t.agent}</span>{' '}
                <span style={{ fontSize: '0.61rem', padding: '0.05rem 0.3rem', borderRadius: '3px', background: 'rgba(255,255,255,0.06)', color: 'var(--text-1)' }}>
                  {t.action}
                </span>{' '}
                <span>{t.detail}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Chat Input */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          sendPrompt();
        }}
        style={{ display: 'flex', gap: '0.4rem', flexShrink: 0 }}
      >
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask AegisAI-SOC (e.g., Investigate 10.0.1.10 and contain if high risk)..."
          style={{
            flex: 1,
            fontSize: '0.72rem',
            padding: '0.42rem 0.6rem',
            borderRadius: '6px',
            border: '1px solid var(--border)',
            background: 'var(--bg-1)',
            color: 'var(--text-1)',
          }}
        />
        <button
          type="submit"
          disabled={loading}
          style={{
            fontSize: '0.72rem',
            fontWeight: 600,
            padding: '0.42rem 0.85rem',
            borderRadius: '6px',
            border: 'none',
            background: 'var(--blue)',
            color: '#fff',
            cursor: loading ? 'wait' : 'pointer',
          }}
        >
          {loading ? 'Thinking…' : 'Send'}
        </button>
      </form>
    </div>
  );
}
