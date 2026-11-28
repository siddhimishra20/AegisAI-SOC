import { useEffect, useRef, useState } from 'react';
import TopologyGraph from './components/TopologyGraph';
import AgentLoopVisualizer from './components/AgentLoopVisualizer';
import AgenticSOCPanel from './components/AgenticSOCPanel';
import LiveLog from './components/LiveLog';

function Stat({ value, label, color }) {
  return (
    <div className="stat">
      <div className="stat-val" style={{ color: color || 'var(--text-1)' }}>{value}</div>
      <div className="stat-lbl">{label}</div>
    </div>
  );
}

export default function App() {
  const [stage, setStage] = useState(null);
  const [payload, setPayload] = useState(null);
  const [blockedIps, setBlockedIps] = useState([]);
  const [watchedIps, setWatchedIps] = useState([]);
  const [trustScores, setTrustScores] = useState({});
  const [logs, setLogs] = useState([]);
  const [wsStatus, setWsStatus] = useState('connecting');
  const [eventCount, setEventCount] = useState(0);
  const wsRef = useRef(null);

  const addLog = (entry) => {
    setLogs((prev) =>
      [
        ...prev,
        {
          id: Date.now() + Math.random(),
          time: new Date().toLocaleTimeString('en-GB', { hour12: false }),
          ...entry,
        },
      ].slice(-150)
    );
  };

  const syncState = async () => {
    try {
      const [pepRes, trustRes] = await Promise.all([
        fetch('http://localhost:8001/api/pep/rules').then((r) => r.json()),
        fetch('http://localhost:8001/api/trust').then((r) => r.json()),
      ]);
      setBlockedIps(pepRes.blocked_ips || []);
      setWatchedIps(pepRes.watched_ips || []);
      setTrustScores(trustRes.trust_scores || {});
    } catch {
      // backend might still be starting
    }
  };

  const resetSOC = async () => {
    await fetch('http://localhost:8001/api/reset', { method: 'POST' });
    await syncState();
    addLog({ type: 'observe', text: 'SOC reset to clean Zero-Trust baseline.' });
  };

  useEffect(() => {
    syncState();
    let retry;
    const connect = () => {
      const ws = new WebSocket('ws://localhost:8001/api/agent-stream');
      wsRef.current = ws;

      ws.onopen = () => {
        setWsStatus('connected');
        addLog({ type: 'observe', text: 'Connected to AegisAI-SOC backend WebSocket.' });
      };
      ws.onclose = () => {
        setWsStatus('disconnected');
        retry = setTimeout(connect, 3000);
      };
      ws.onerror = () => setWsStatus('error');
      ws.onmessage = (e) => {
        const { stage: s, data: d } = JSON.parse(e.data);
        setStage(s);
        setPayload(d);
        setEventCount((n) => n + 1);
        if (d?.message) {
          addLog({ type: s.toLowerCase(), text: d.message });
        } else if (d?.action) {
          addLog({ type: s.toLowerCase(), text: `${d.action.toUpperCase()} executed on ${d.ip}` });
        }
        syncState();
      };
    };
    connect();
    return () => {
      clearTimeout(retry);
      wsRef.current?.close();
    };
  }, []);

  return (
    <div style={{ height: '100vh', display: 'flex', flexDirection: 'column', overflow: 'hidden', padding: '0.875rem', gap: '0.75rem' }}>
      <header style={{ flexShrink: 0, display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingBottom: '0.6rem', borderBottom: '1px solid var(--border)' }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'baseline', gap: '0.5rem' }}>
            <h1 style={{ fontSize: '1rem', fontWeight: 700, letterSpacing: '-0.02em', color: 'var(--text-1)' }}>
              AegisAI-SOC
            </h1>
            <span style={{ fontSize: '0.65rem', fontWeight: 500, color: 'var(--text-2)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>
              Multi-Agent Zero-Trust Operations Center
            </span>
          </div>
          <p style={{ fontSize: '0.68rem', color: 'var(--text-2)', marginTop: '2px' }}>
            LangGraph Multi-Agent · Groq Llama 3.3 70B · MITRE/NIST RAG · HITL Governance · Standalone Simulator
          </p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
          <button
            onClick={resetSOC}
            style={{ fontSize: '0.68rem', fontWeight: 600, padding: '0.28rem 0.65rem', borderRadius: '4px', border: '1px solid rgba(239,68,68,0.4)', background: 'rgba(239,68,68,0.12)', color: 'var(--red)', cursor: 'pointer' }}
          >
            RESET SOC
          </button>
          <span className={`badge ${wsStatus === 'connected' ? 'badge-green' : wsStatus === 'connecting' ? 'badge-blue' : 'badge-red'}`}>
            <span style={{ width: 5, height: 5, borderRadius: '50%', background: 'currentColor', display: 'inline-block' }} />
            {wsStatus === 'connected' ? 'Agent Live' : wsStatus === 'connecting' ? 'Connecting…' : 'Disconnected'}
          </span>
        </div>
      </header>

      <div style={{ flexShrink: 0, display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '0.65rem' }}>
        <Stat value={eventCount} label="Agent & Telemetry Events" />
        <Stat value={watchedIps.length} label="Nodes Under Watch" color="var(--amber)" />
        <Stat value={blockedIps.length} label="Nodes Isolated (PEP)" color="var(--red)" />
        <Stat
          value={Object.entries(trustScores).map(([ip, s]) => `${ip.split('.').pop()}:${(s * 100).toFixed(0)}%`).join(' | ') || '100%'}
          label="Node Trust Scores (.10 / .4.10 / .5.10)"
          color="var(--green)"
        />
      </div>

      <div style={{ flex: 1, display: 'grid', gridTemplateColumns: '0.95fr 1.25fr 280px', gap: '0.75rem', minHeight: 0, overflow: 'hidden' }}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem', minHeight: 0, overflow: 'hidden' }}>
          <div style={{ flex: '0 0 auto', display: 'flex', minHeight: 0, overflowX: 'auto' }}>
            <TopologyGraph blockedIps={blockedIps} watchedIps={watchedIps} activeAttack={null} />
          </div>
          <AgentLoopVisualizer stage={stage} payload={payload} />
        </div>

        <AgenticSOCPanel onStateSync={syncState} />

        <LiveLog logs={logs} />
      </div>
    </div>
  );
}
