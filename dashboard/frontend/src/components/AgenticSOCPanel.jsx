import { useState } from 'react';

const API = 'http://localhost:8001/api';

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

export default function AgenticSOCPanel({ onStateSync }) {
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [sessionId, setSessionId] = useState(null);
  const [result, setResult] = useState(null);
  const [pepFailure, setPepFailure] = useState(false);
  const [feedback, setFeedback] = useState('');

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
    try {
      const res = await fetch(`${API}/agent/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: text, session_id: sessionId }),
      });
      const data = await res.json();
      setSessionId(data.session_id);
      setResult(data);
      setInput('');
      if (onStateSync) onStateSync();
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  const submitHitl = async (decision) => {
    if (!sessionId || loading) return;
    setLoading(true);
    try {
      const res = await fetch(`${API}/agent/hitl`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session_id: sessionId, decision, feedback }),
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

  return (
    <div
      className="card"
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: '0.6rem',
        padding: '0.75rem',
        minHeight: 0,
        overflow: 'hidden',
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexShrink: 0 }}>
        <span style={{ fontSize: '0.75rem', fontWeight: 700, color: 'var(--text-1)', letterSpacing: '0.02em' }}>
          MULTI-AGENT SOC COPILOT (LangGraph + Groq + RAG)
        </span>
        <button
          onClick={togglePepFailure}
          style={{
            fontSize: '0.65rem',
            padding: '0.2rem 0.5rem',
            borderRadius: '4px',
            border: '1px solid var(--border)',
            background: pepFailure ? 'rgba(239,68,68,0.2)' : 'transparent',
            color: pepFailure ? 'var(--red)' : 'var(--text-2)',
            cursor: 'pointer',
          }}
        >
          {pepFailure ? 'PEP Failure: ON' : 'Simulate PEP Failure: OFF'}
        </button>
      </div>

      {/* Quick Scenario Injection + Quick Prompts */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', flexShrink: 0 }}>
        {QUICK_SCENARIOS.map((sc) => (
          <button
            key={sc.key}
            onClick={() => injectScenario(sc.key)}
            style={{
              fontSize: '0.64rem',
              padding: '0.2rem 0.45rem',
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
              padding: '0.2rem 0.45rem',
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

      {/* Output: Plan, Trace, Citations, Response, HITL */}
      <div style={{ flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '0.5rem', minHeight: 0 }}>
        {!result && (
          <div style={{ fontSize: '0.72rem', color: 'var(--text-2)', padding: '0.5rem' }}>
            Inject a scenario above (or ask a question below) to launch the 3-agent LangGraph investigation pipeline.
          </div>
        )}

        {result?.final_response && (
          <div
            style={{
              fontSize: '0.74rem',
              lineHeight: 1.45,
              padding: '0.55rem',
              borderRadius: '6px',
              background: result.clarification_needed
                ? 'rgba(245,158,11,0.12)'
                : result.hitl_status === 'pending'
                ? 'rgba(239,68,68,0.12)'
                : 'rgba(16,185,129,0.1)',
              border: '1px solid var(--border)',
              whiteSpace: 'pre-wrap',
            }}
          >
            {result.final_response}
          </div>
        )}

        {result?.hitl_required && result?.hitl_status === 'pending' && (
          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              gap: '0.4rem',
              alignItems: 'center',
              padding: '0.45rem',
              borderRadius: '6px',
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
                padding: '0.3rem 0.45rem',
                borderRadius: '4px',
                border: '1px solid var(--border)',
                background: 'var(--bg-1)',
                color: 'var(--text-1)',
              }}
            />
            <button onClick={() => submitHitl('approved')} style={{ fontSize: '0.68rem', padding: '0.3rem 0.6rem', background: 'var(--red)', color: '#fff', border: 'none', borderRadius: '4px', cursor: 'pointer' }}>
              Approve
            </button>
            <button onClick={() => { setFeedback('watch'); submitHitl('modified'); }} style={{ fontSize: '0.68rem', padding: '0.3rem 0.6rem', background: 'var(--amber)', color: '#000', border: 'none', borderRadius: '4px', cursor: 'pointer' }}>
              Downgrade to Watch
            </button>
            <button onClick={() => submitHitl('rejected')} style={{ fontSize: '0.68rem', padding: '0.3rem 0.6rem', background: 'transparent', color: 'var(--text-2)', border: '1px solid var(--border)', borderRadius: '4px', cursor: 'pointer' }}>
              Reject
            </button>
          </div>
        )}

        {result?.plan?.length > 0 && (
          <div style={{ fontSize: '0.68rem' }}>
            <div style={{ fontWeight: 700, color: 'var(--text-2)', marginBottom: '0.2rem' }}>DYNAMIC EXECUTION PLAN</div>
            {result.plan.map((p) => (
              <div key={p.id} style={{ display: 'flex', justifyContent: 'space-between', padding: '0.15rem 0', borderBottom: '1px dashed rgba(255,255,255,0.06)' }}>
                <span>{p.id}. {p.step} <em style={{ color: 'var(--text-2)' }}>({p.owner})</em></span>
                <span style={{ fontWeight: 600, color: p.status === 'done' ? 'var(--green)' : p.status === 'adapted' ? 'var(--amber)' : 'var(--blue)' }}>
                  {p.status.toUpperCase()}
                </span>
              </div>
            ))}
          </div>
        )}

        {result?.rag_citations?.length > 0 && (
          <div style={{ fontSize: '0.66rem', color: 'var(--blue)' }}>
            <strong>RAG Citations:</strong> {result.rag_citations.join(' · ')}
          </div>
        )}

        {result?.agent_trace?.length > 0 && (
          <div style={{ fontSize: '0.66rem' }}>
            <div style={{ fontWeight: 700, color: 'var(--text-2)', marginBottom: '0.2rem' }}>AGENT COLLABORATION TRACE</div>
            {result.agent_trace.map((t, i) => (
              <div key={i} style={{ marginBottom: '0.2rem', color: 'var(--text-2)' }}>
                <strong style={{ color: 'var(--text-1)' }}>[{t.agent}]</strong> {t.action}: {t.detail}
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
            padding: '0.4rem 0.6rem',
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
            padding: '0.4rem 0.8rem',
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

