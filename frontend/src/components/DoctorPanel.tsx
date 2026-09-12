import { useEffect, useRef, useState } from 'react';
import {
  fetchDoctorReport, fetchDoctorPreflight, runDoctorStream,
  type DoctorReport, type DoctorCheck, type DoctorPreflight, type DoctorStatus,
} from '../api';
import { Alert, Button, Modal } from './ui';

// The Hannibal Doctor: a fast read-only self-check plus a GUARDED maintenance
// cycle (git pull --ff-only → uv sync → tool refresh → self-check → fast test
// subset), streamed step-by-step from POST /api/doctor/run. It never restarts
// the server — a source/dep change ends with a manual "restart required" banner.
// Kept as its own component so SettingsPanel stays lean.

type StepStatus = DoctorStatus | 'running';

interface StepRow {
  id: string;
  label: string;
  status: StepStatus;
  detail: string;
  lines?: string[];
}

const GLYPH: Record<StepStatus, string> = {
  ok: '✓', warn: '⚠', fail: '✕', skip: '–', running: '↻',
};
// Monochrome semantics via theme vars (no colored/pictographic emoji).
const TONE: Record<StepStatus, string> = {
  ok: 'var(--green)', warn: 'var(--yellow)', fail: 'var(--red)',
  skip: 'var(--text-muted)', running: 'var(--text-secondary)',
};

const sectionStyle: React.CSSProperties = {
  background: 'var(--bg-surface)', border: '1px solid var(--border)',
  borderRadius: 8, padding: 20, marginBottom: 16,
};
const headingStyle: React.CSSProperties = {
  fontFamily: 'var(--font-mono)', fontSize: 'var(--text-lg)', fontWeight: 600, color: 'var(--text-primary)',
  marginBottom: 8, letterSpacing: '0.02em',
};
const descStyle: React.CSSProperties = {
  fontSize: 'var(--text-base)', color: 'var(--text-secondary)', marginBottom: 18, lineHeight: 1.65,
};

function Glyph({ status }: { status: StepStatus }) {
  return (
    <span aria-hidden style={{
      display: 'inline-block', width: 16, textAlign: 'center', flexShrink: 0,
      color: TONE[status], fontFamily: 'var(--font-mono)', fontWeight: 700,
    }}>{GLYPH[status]}</span>
  );
}

function LineDump({ lines }: { lines: string[] }) {
  if (!lines.length) return null;
  return (
    <pre style={{
      margin: '4px 0 0 26px', padding: '6px 8px', maxHeight: 160, overflow: 'auto',
      background: 'var(--bg-black)', border: '1px solid var(--border)', borderRadius: 4,
      fontSize: 'var(--text-xs)', fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)',
      whiteSpace: 'pre-wrap', wordBreak: 'break-word',
    }}>{lines.join('\n')}</pre>
  );
}

export function DoctorPanel() {
  const [report, setReport] = useState<DoctorReport | null>(null);
  const [reportErr, setReportErr] = useState<string | null>(null);
  const [loadingReport, setLoadingReport] = useState(false);
  const [showAll, setShowAll] = useState(false);

  const [preflight, setPreflight] = useState<DoctorPreflight | null>(null);

  const [running, setRunning] = useState(false);
  const [steps, setSteps] = useState<StepRow[]>([]);
  const [runError, setRunError] = useState<string | null>(null);
  const [done, setDone] = useState<{ overall: string; restart_required: boolean } | null>(null);
  const [skipTests, setSkipTests] = useState(false);
  const [confirmUpdate, setConfirmUpdate] = useState(false);   // gate the guarded update/self-heal

  const abortRef = useRef<null | (() => void)>(null);

  async function loadDiagnostics() {
    setLoadingReport(true);
    setReportErr(null);
    try {
      setReport(await fetchDoctorReport());
    } catch (err) {
      setReportErr(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingReport(false);
    }
  }

  async function loadPreflight() {
    try {
      setPreflight(await fetchDoctorPreflight());
    } catch {
      setPreflight(null);
    }
  }

  useEffect(() => {
    loadDiagnostics();
    loadPreflight();
    return () => { abortRef.current?.(); };
  }, []);

  function runUpdate() {
    setConfirmUpdate(false);   // close the confirm dialog — the user has approved
    setRunning(true);
    setRunError(null);
    setDone(null);
    setSteps([]);

    const upsert = (row: StepRow) => setSteps(prev => {
      const i = prev.findIndex(s => s.id === row.id);
      if (i === -1) return [...prev, row];
      const next = prev.slice();
      next[i] = { ...next[i], ...row };
      return next;
    });

    abortRef.current = runDoctorStream({ skipTests }, (ev) => {
      const type = ev.type as string;
      if (type === 'start') {
        const ids = (ev.steps as string[]) ?? [];
        setSteps(ids.map(id => ({ id, label: id, status: 'running' as StepStatus, detail: 'queued' })));
      } else if (type === 'step') {
        upsert({
          id: ev.id as string,
          label: (ev.label as string) ?? (ev.id as string),
          status: (ev.status as StepStatus) ?? 'running',
          detail: (ev.detail as string) ?? '',
          lines: ev.lines as string[] | undefined,
        });
      } else if (type === 'error') {
        setRunError((ev.error as string) ?? 'unknown error');
      } else if (type === 'done') {
        setDone({
          overall: (ev.overall as string) ?? 'fail',
          restart_required: Boolean(ev.restart_required),
        });
        if (ev.report) setReport(ev.report as DoctorReport);
        setRunning(false);
        abortRef.current = null;
        loadPreflight();
      }
    });
  }

  const summary = report?.summary ?? {};
  const visibleChecks: DoctorCheck[] = (report?.results ?? []).filter(
    c => showAll || c.status === 'fail' || c.status === 'warn',
  );

  return (
    <>
      {/* Self-check / diagnostics */}
      <section style={sectionStyle}>
        <div style={headingStyle}>System Doctor</div>
        <div style={descStyle}>
          A fast, offline self-check that this box has what ĦΔΠΠΙΒΔŁ needs: external tools on
          PATH plus the local runtime (config, database, data dir, embedder). Read-only; safe to
          run any time.
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 14, flexWrap: 'wrap', marginBottom: 12 }}>
          <Button variant="secondary" onClick={loadDiagnostics} disabled={loadingReport}>
            {loadingReport ? <><span className="spinner on-current" aria-hidden="true" style={{ marginRight: 6 }} />Checking…</> : '↻ Run diagnostics'}
          </Button>
          {report && (
            <span style={{ fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', display: 'flex', gap: 10 }}>
              <span style={{ color: 'var(--green)' }}>{summary.ok ?? 0} ok</span>
              <span style={{ color: 'var(--yellow)' }}>{summary.warn ?? 0} warn</span>
              <span style={{ color: 'var(--red)' }}>{summary.fail ?? 0} fail</span>
              <span>{summary.skip ?? 0} skip</span>
              <span>· v{report.hannibal_version}</span>
            </span>
          )}
        </div>

        {reportErr && <Alert tone="error">Diagnostics failed: {reportErr}</Alert>}

        {report && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {visibleChecks.length === 0 && (
              <div style={{ fontSize: 'var(--text-sm)', color: 'var(--green)', fontFamily: 'var(--font-mono)' }}>
                ✓ No warnings or failures.
              </div>
            )}
            {visibleChecks.map(c => (
              <div key={c.id} style={{ fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)' }}>
                <div style={{ display: 'flex', alignItems: 'baseline', gap: 8 }}>
                  <Glyph status={c.status} />
                  <span style={{ color: 'var(--text-secondary)', minWidth: 0 }}>
                    <span style={{ color: 'var(--text-muted)' }}>[{c.group}]</span> {c.label}
                    {c.detail ? <span style={{ color: 'var(--text-muted)' }}>: {c.detail}</span> : null}
                  </span>
                </div>
                {c.fix && (
                  <div style={{ marginLeft: 26, color: 'var(--text-muted)', fontSize: 'var(--text-xs)' }}>
                    fix: <code>{c.fix}</code>
                  </div>
                )}
              </div>
            ))}
            {(report.results.length > visibleChecks.length || showAll) && (
              <button
                type="button"
                onClick={() => setShowAll(s => !s)}
                style={{
                  alignSelf: 'flex-start', marginTop: 4, background: 'none', border: 'none',
                  color: 'var(--text-muted)', cursor: 'pointer', fontFamily: 'var(--font-mono)',
                  fontSize: 'var(--text-xs)', padding: 0,
                }}
              >
                {showAll ? 'Show only warnings & failures' : `Show all ${report.results.length} checks`}
              </button>
            )}
          </div>
        )}
      </section>

      {/* Guarded update / self-heal */}
      <section style={sectionStyle}>
        <div style={headingStyle}>Update &amp; Verify</div>
        <div style={descStyle}>
          Pull the latest ĦΔΠΠΙΒΔŁ source, sync dependencies, rebuild the web UI when the pull
          touches it, refresh tools, then re-run the self-check and a fast test subset, streamed
          step by step. The pull is fast-forward only and aborts if your working tree has
          uncommitted changes; nothing here restarts the server, so updated backend code takes
          effect on your next backend restart (a rebuilt UI just needs a browser refresh).
        </div>

        {preflight && (
          <div style={{ fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', marginBottom: 12 }}>
            {preflight.is_git
              ? <>branch <span style={{ color: 'var(--text-secondary)' }}>{preflight.branch}</span> @ {preflight.head}
                  {preflight.dirty
                    ? <span style={{ color: 'var(--yellow)' }}> · {preflight.dirty_files.length} uncommitted change(s)</span>
                    : <span style={{ color: 'var(--green)' }}> · clean</span>}
                </>
              : <span style={{ color: 'var(--yellow)' }}>not a git work tree: the update path is unavailable (self-check still works)</span>}
          </div>
        )}

        {preflight?.dirty && (
          <Alert tone="warning" style={{ marginBottom: 12 }}>
            ⚠ Working tree has uncommitted changes. Commit or stash them first. The update refuses
            to pull over local edits and never discards your work.
          </Alert>
        )}

        <div style={{ display: 'flex', alignItems: 'center', gap: 16, flexWrap: 'wrap', marginBottom: 12 }}>
          <Button
            variant="primary"
            onClick={() => setConfirmUpdate(true)}
            disabled={running || (preflight ? !preflight.can_update : false)}
            title="git pull --ff-only → uv sync → refresh tools → self-check → fast tests"
          >
            {running ? <><span className="spinner on-current" aria-hidden="true" style={{ marginRight: 6 }} />Updating…</> : 'Update & verify'}
          </Button>
          <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}
            title="Skip the fast pytest subset (still runs git pull, uv sync, and the self-check)">
            <input type="checkbox" checked={skipTests} disabled={running}
              onChange={e => setSkipTests(e.target.checked)} />
            Skip tests
          </label>
        </div>

        {steps.length > 0 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 4 }}>
            {steps.map(s => (
              <div key={s.id} style={{ fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)' }}>
                <div style={{ display: 'flex', alignItems: 'baseline', gap: 8 }}>
                  <Glyph status={s.status} />
                  <span style={{ color: 'var(--text-primary)' }}>{s.label}</span>
                  {s.detail ? <span style={{ color: 'var(--text-muted)' }}>: {s.detail}</span> : null}
                </div>
                {s.lines && s.lines.length > 0 && <LineDump lines={s.lines} />}
              </div>
            ))}
          </div>
        )}

        {runError && <Alert tone="error" style={{ marginTop: 12 }}>Update error: {runError}</Alert>}

        {done && (
          <div style={{ marginTop: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
            <Alert tone={done.overall === 'pass' ? 'success' : 'error'}>
              {done.overall === 'pass'
                ? '✓ Update & verify completed cleanly.'
                : '✕ Update & verify reported failures. See the steps above.'}
            </Alert>
            {done.restart_required && (
              <Alert tone="warning">
                ⚠ Restart required. Source and/or dependencies changed. Restart the ĦΔΠΠΙΒΔŁ backend
                for the update to take effect.
              </Alert>
            )}
          </div>
        )}
      </section>

      {/* Confirm the guarded update before it touches the working tree / dependencies. */}
      {confirmUpdate && (
        <Modal
          onClose={() => setConfirmUpdate(false)}
          ariaLabel="Confirm update and verify"
          align="center"
          maxWidth={460}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
            <div style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-lg)', fontWeight: 700, color: 'var(--text-primary)' }}>
              Update &amp; verify on this server?
            </div>
            <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', lineHeight: 'var(--leading-normal)' }}>
              This will run on THIS server:
              <ul style={{ margin: 'var(--space-2) 0', paddingLeft: '1.2em', display: 'flex', flexDirection: 'column', gap: 'var(--space-1)' }}>
                <li>git pull --ff-only (aborts if you have uncommitted changes)</li>
                <li>uv sync (update dependencies)</li>
                <li>refresh tool availability</li>
                <li>self-check + a fast test subset</li>
              </ul>
              New code/dependencies will NOT take effect until you restart the backend.
            </div>
            <div style={{ display: 'flex', gap: 'var(--space-2)', justifyContent: 'flex-end' }}>
              <Button variant="secondary" onClick={() => setConfirmUpdate(false)}>Cancel</Button>
              <Button variant="primary" onClick={runUpdate}>Update &amp; verify</Button>
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}
