import { useEffect, useRef, useState } from 'react';
import TopologyGraph from './components/TopologyGraph';
import AgentLoopVisualizer from './components/AgentLoopVisualizer';
import AgenticSOCPanel from './components/AgenticSOCPanel';
import LiveLog from './components/LiveLog';

const NODE_LABELS = {
  '10.0.1.10': 'Attacker (.1.10)',
  '10.0.4.10': 'Critical (.4.10)',
  '10.0.5.10': 'User (.5.10)',
};

function Stat({ value, label, color }) {
  return (
    <div className="stat">
      <div className="stat-val" style={{ color: color || 'var(--text-1)', fontSize: typeof value === 'string' && value.length > 16 ? '0.82rem' : undefined }}>
        {value}
      </div>
      <div className="stat-lbl">{label}</div>
    </div>
  );
}

function ResizeHandle({ direction = 'vertical', onDrag }) {
  const onMouseDown = (e) => {
    e.preventDefault();
    const startPos = direction === 'vertical' ? e.clientX : e.clientY;
    const onMove = (ev) => {
      const current = direction === 'vertical' ? ev.clientX : ev.clientY;
      onDrag(current - startPos);
    };
    const onUp = () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
  };

  return (
    <div
      onMouseDown={onMouseDown}
      title="Drag to resize panels"
      style={{
        cursor: direction === 'vertical' ? 'col-resize' : 'row-resize',
        width: direction === 'vertical' ? '8px' : '100%',
        height: direction === 'vertical' ? '100%' : '8px',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        flexShrink: 0,
        userSelect: 'none',
      }}
    >
      <div
        style={{
          width: direction === 'vertical' ? '2px' : '40px',
          height: direction === 'vertical' ? '40px' : '2px',
          borderRadius: '2px',
          background: 'rgba(255,255,255,0.18)',
        }}
      />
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

  // Adjustable panel sizes (percentage / px)
  const [leftPct, setLeftPct] = useState(42);
  const [rightWidth, setRightWidth] = useState(280);
  const [topoHeight, setTopoHeight] = useState(320);
  const containerRef = useRef(null);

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

  const trustSummary =
    Object.entries(trustScores)
      .map(([ip, s]) => `${NODE_LABELS[ip] || ip}: ${(s * 100).toFixed(0)}%`)
      .join(' · ') || 'All 100%';

  return (
    <div style={{ minHeight: '100vh', height: '100vh', display: 'flex', flexDirection: 'column', overflow: 'hidden', padding: '0.75rem', gap: '0.65rem' }}>
      <header style={{ flexShrink: 0, display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingBottom: '0.5rem', borderBottom: '1px solid var(--border)' }}>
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
            LangGraph Multi-Agent · Groq Llama 3.3 70B · MITRE/NIST RAG · HITL Governance · Resizable Layout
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

      <div style={{ flexShrink: 0, display: 'grid', gridTemplateColumns: '0.8fr 0.8fr 0.8fr 1.6fr', gap: '0.6rem' }}>
        <Stat value={eventCount} label="Agent & Telemetry Events" />
        <Stat value={watchedIps.length} label="Nodes Under Watch" color="var(--amber)" />
        <Stat value={blockedIps.length} label="Nodes Isolated (PEP)" color="var(--red)" />
        <Stat value={trustSummary} label="Node Trust Scores" color="var(--green)" />
      </div>

      {/* Main Resizable Workspace */}
      <div ref={containerRef} style={{ flex: 1, display: 'flex', minHeight: 0, overflow: 'hidden' }}>
        {/* Left Column: Topology + OODA Visualizer (with vertical resize handle) */}
        <div style={{ width: `${leftPct}%`, minWidth: '300px', display: 'flex', flexDirection: 'column', minHeight: 0, overflow: 'hidden' }}>
          <div style={{ height: `${topoHeight}px`, minHeight: '200px', overflow: 'auto', flexShrink: 0 }}>
            <TopologyGraph blockedIps={blockedIps} watchedIps={watchedIps} activeAttack={null} />
          </div>
          <ResizeHandle
            direction="horizontal"
            onDrag={(dy) => setTopoHeight((h) => Math.max(180, Math.min(520, h + dy * 0.08)))}
          />
          <div style={{ flex: 1, minHeight: '140px', overflow: 'auto' }}>
            <AgentLoopVisualizer stage={stage} payload={payload} />
          </div>
        </div>

        <ResizeHandle
          direction="vertical"
          onDrag={(dx) => {
            const w = containerRef.current?.clientWidth || 1200;
            setLeftPct((p) => Math.max(25, Math.min(60, p + (dx / w) * 8)));
          }}
        />

        {/* Center Column: Multi-Agent Copilot */}
        <div style={{ flex: 1, minWidth: '320px', minHeight: 0, overflow: 'hidden' }}>
          <AgenticSOCPanel onStateSync={syncState} />
        </div>

        <ResizeHandle
          direction="vertical"
          onDrag={(dx) => setRightWidth((w) => Math.max(200, Math.min(460, w - dx * 0.08)))}
        />

        {/* Right Column: Live Event Log */}
        <div style={{ width: `${rightWidth}px`, minWidth: '200px', minHeight: 0, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
          <LiveLog logs={logs} />
        </div>
      </div>
    </div>
  );
}
