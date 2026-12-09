import { useEffect, useRef, useState } from 'react'
import { Link, useOutletContext } from 'react-router-dom'
import { api } from '../../../api/client.js'
import { SEV_PALETTE } from '../../../components/SevBadge.jsx'
import { labelOf } from '../../../lib/incidentVocab.js'
import { useDialogFocus } from '../../../hooks/useDialogFocus.js'
import { formatLocal } from '../../../lib/datetime.js'
import ExhibitPicker, { DraftBadge } from '../../../components/ExhibitPicker.jsx'
import RunRecord from '../../../components/RunRecord.jsx'
import LocalDateTimePicker from '../../../components/LocalDateTimePicker.jsx'
import UploadProgress, { useChunkedUpload } from '../../../components/UploadProgress.jsx'
import { useOutboundConfirm } from '../../../components/OutboundConfirm.jsx'
import FocusFold, { FocusHelp } from '../../../components/FocusFold.jsx'
import { useFocus, useFold } from '../../../hooks/useFocus.jsx'

// U8.1 — Email analyzer (phishing triage). One input control: paste raw headers, pick a
// single .eml/.msg, pick several, or a single .zip of them (multi/zip silently routes to
// the batch endpoint) → verdict + findings, a message summary (subject/sender/recipient/
// source IP), a sanitized+sandboxed email preview, full raw headers, hop chain,
// Safelink-unwrapped URLs (→ IOC), attachments (→ quarantine Artifact), and "Register as
// exhibit" (→ Evidence). Parsing itself never hits the network; SPF/DMARC/DKIM are additionally
// cross-checked against a live DNS lookup so the header's own claim isn't trusted blindly
// (queries go to the claimed sender domain, same as any receiving mail server would do —
// never to a URL/host found inside the message).

const VERDICT_COLOR = { red: 'var(--crit)', amber: 'var(--med)', green: 'var(--ok)' }
const SEV_COLOR     = { high: 'var(--crit)', medium: 'var(--med)', low: 'var(--muted)' }
const PROMOTE_AS    = { url: 'URL', domain: 'Domain', ip: 'IP' }   // a link's ioc_type, sorted by the API
// "Exhibit" is not used on the Evidence tab yet, so the button says what it means.
const EXHIBIT_HINT  = 'Exhibit = an evidence item. Adds this message to Evidence, re-hashed, with a custody log.'
const MAX_EMAIL_BYTES = 25 * 1024 * 1024
// G3 — Received-header times are written by the mail servers, not the device: no clock offset applies.
const EMAIL_OFFSET_NOTE = 'not applied — relay times come from the mail servers, not the device'

export default function EmailAnalyzer() {
  const { inc, isClosed: incidentClosed, viewer } = useOutletContext()
  const incidentId = inc.id
  // G-fix FE-L12: viewers get the closed-incident view of the write controls (the API refuses them).
  const isClosed = incidentClosed || !!viewer
  // Closed incident: every write here is 409 incident_closed (R66) — analyses stay readable.
  const CLOSED_TITLE = incidentClosed ? 'Closed incidents are read-only'
    : isClosed ? 'Read-only: viewers can’t change the incident' : undefined

  const [raw, setRaw]         = useState('')
  const [files, setFiles]     = useState([])   // one file, many files, or a single .zip -- one control
  const [busy, setBusy]       = useState(false)
  // TE (D3): link imported hops to the entity their relay host names — on by default, visible beside the button.
  const [hopLink, setHopLink] = useState(true)
  const up = useChunkedUpload()   // G1 stage 3b: a single message file goes up as a chunked upload
  const [error, setError]     = useState(null)
  const [analysis, setAnalysis] = useState(null)
  const [history, setHistory] = useState([])
  const [pickedUrls, setPickedUrls] = useState({})   // url -> bool
  const [note, setNote]       = useState(null)
  const [showHtmlPreview, setShowHtmlPreview] = useState(false)
  const [containOpen, setContainOpen] = useState(false)   // P3 dialog

  const [batchResult, setBatchResult] = useState(null)
  const [batchFilter, setBatchFilter] = useState(null)
  // G3 — Upload (registers a draft exhibit first) | From a registered exhibit
  const [mode, setMode]           = useState('upload')
  const [exhibitId, setExhibitId] = useState('')
  const [acquiredAt, setAcquiredAt] = useState('')
  const [exhibitsKey, setExhibitsKey] = useState(0)
  // Focus (FM5): previous analyses fold to one count line (shown while a batch filter is on), and the
  // Authentication / Received chain / Domain auth check block folds into a <details> after Attachments.
  const { focus } = useFocus()
  const histFold = useFold()

  const loadHistory = () => api.listEmailAnalyses(incidentId).then(r => setHistory(r.items || [])).catch(() => {})
  useEffect(() => { loadHistory() }, [incidentId])

  // P1 — earlier incidents that hold this email's indicators. Loaded after the analysis; never blocks it.
  const [seen, setSeen] = useState(null)   // null | {loading} | {failed} | {data}
  useEffect(() => {
    if (!analysis?.id) { setSeen(null); return }
    let live = true
    setSeen({ loading: true })
    api.getEmailSeenBefore(incidentId, analysis.id)
      .then(r => { if (live) setSeen({ data: r }) })
      .catch(() => { if (live) setSeen({ failed: true }) })
    return () => { live = false }
  }, [incidentId, analysis?.id])
  const seenByRow = rowHits(seen?.data)

  // Multiple files, or a single .zip, go through the batch endpoint; a lone
  // .eml/.msg (or pasted text) goes through the single endpoint -- one input
  // control, the choice of endpoint is just plumbing the analyst never sees.
  const isBatchUpload = !raw.trim() && (files.length > 1 || (files.length === 1 && files[0].name.toLowerCase().endsWith('.zip')))

  // Default to the rendered view whenever a *different* email is loaded (a
  // real preview, not a raw-text dump) -- an action on the SAME email
  // (act(), below) must not fight the analyst's own toggle.
  useEffect(() => { setShowHtmlPreview(!!analysis?.body_html) }, [analysis?.id])

  async function run() {
    if (!raw.trim() && files.length === 0) { setError('Paste raw headers or choose one or more .eml/.msg files (or a .zip).'); return }
    setBusy(true); setError(null); setNote(null); setBatchResult(null)
    try {
      if (isBatchUpload) {
        const r = await api.analyzeEmailBulk(incidentId, files, { acquiredAt: acquiredAt || null })
        setBatchResult(r); setBatchFilter(r.batch_id)
        if (r.analyzed.length) { setAnalysis(r.analyzed[r.analyzed.length - 1]); setPickedUrls({}) }
      } else {
        const f = files[0] || null
        const a = await api.analyzeEmail(incidentId, { raw: raw.trim() || null, file: f, acquiredAt: acquiredAt || null },
                                         f ? up.start(f.size) : {})
        setAnalysis(a); setPickedUrls({})
      }
      setRaw(''); setFiles([]); setAcquiredAt('')
      loadHistory(); setExhibitsKey(k => k + 1)
    } catch (e) {
      setError(e.message || 'Analyze failed')
      if (e.data?.evidence_id) setExhibitsKey(k => k + 1)   // registered, but not analysed: it can be picked below
    }
    finally { up.done(); setBusy(false) }
  }

  // G3 — analyse a registered exhibit (re-hashed first; a mismatch freezes it)
  async function runExhibit() {
    if (!exhibitId) return
    setBusy(true); setError(null); setNote(null); setBatchResult(null)
    try {
      setAnalysis(await api.analyzeEmailFromEvidence(incidentId, exhibitId)); setPickedUrls({})
      loadHistory()
    } catch (e) {
      setError(e.message || 'Could not analyse the exhibit')
      if (e.status === 409) setExhibitsKey(k => k + 1)
    } finally { setBusy(false) }
  }

  async function open(aid) {
    setBusy(true); setError(null); setNote(null)
    try { setAnalysis(await api.getEmailAnalysis(incidentId, aid)); setPickedUrls({}) }
    catch (e) { setError(e.message) } finally { setBusy(false) }
  }

  async function act(fn, msg) {
    setBusy(true); setError(null); setNote(null)
    try { const a = await fn(); setAnalysis(a); setNote(msg); loadHistory() }
    catch (e) { setError(e.message || 'Action failed') } finally { setBusy(false) }
  }

  function urlIocPayload() {
    const out = []
    for (const u of analysis.urls || []) {
      if (!pickedUrls[u.url] || !u.ioc_type) continue
      // The API sorts each link (its Safelink target when wrapped): the full request
      // URL when it has a path or query, else the bare domain (or IP).
      out.push({ type: u.ioc_type, value: u.ioc_value })
    }
    const oip = analysis.headers?.origin_ip
    if (oip && pickedUrls.__origin__) out.push({ type: 'ip', value: oip })
    return out
  }

  const a = analysis
  const auth = a?.headers?.auth || {}
  const hops = a?.headers?.hops || []
  // The backend's own counts: hops the import takes, and those still on the Timeline.
  const hopImport = a?.hop_import || { importable: 0, already_imported: 0 }
  const hopsOnTimeline = hopImport.importable > 0 && hopImport.already_imported >= hopImport.importable
  // Imported before, but an event was deleted since: the import adds back only the missing ones.
  const hopsMarked = hops.some(h => h.timeline_event_id)
  const av = a?.auth_verified || null
  // Focus (FM5): a fired check (red badge or ⚠) stays visible: the folded block opens and its summary is marked.
  const authWarn = focus && !!a && (
    [auth.spf, auth.dkim, auth.dmarc].some(v => ['fail', 'softfail'].includes((v || '').toLowerCase()))
    || (!!av && !av.error && (av.ip_in_spf === false || !av.spf?.found || !av.dmarc?.found || av.dkim?.found === false))
    || hops.some(h => h.delay_seconds != null && h.delay_seconds < -60))
  const historyFolded = histFold.fold && !batchFilter

  const authBlock = a && (<>
    {/* Auth alignment */}
    <h4 className="panel-h" style={{ marginTop: 'var(--space-4)' }}>Authentication <span style={{ fontWeight: 400, color: 'var(--muted)', fontSize: 12 }}>· header claim vs. live DNS</span></h4>
    <table className="table" style={{ fontSize: 12, maxWidth: 520 }}>
      <thead><tr><th>Check</th><th>Header claims</th><th>Live DNS</th><th>Domain</th></tr></thead>
      <tbody>
        <tr>
          <td>SPF</td>
          <td><AuthBadge value={auth.spf} /></td>
          <td><LiveSpfBadge av={av} /></td>
          <td style={{ fontFamily: 'var(--font-mono)' }}>{auth.spf_domain || av?.domain || '—'}</td>
        </tr>
        <tr>
          <td>DKIM</td>
          <td><AuthBadge value={auth.dkim} /></td>
          <td><LiveDkimBadge av={av} /></td>
          <td style={{ fontFamily: 'var(--font-mono)' }}>{auth.dkim_domain || '—'}</td>
        </tr>
        <tr>
          <td>DMARC</td>
          <td><AuthBadge value={auth.dmarc} /></td>
          <td><LiveDmarcBadge av={av} /></td>
          <td>—</td>
        </tr>
      </tbody>
    </table>
    {av?.error && <div style={{ fontSize: 11, color: 'var(--dim)', marginTop: 4 }}>{av.skipped ? av.error : `Live validation unavailable: ${av.error}`}</div>}

    {/* Hop chain */}
    <h4 className="panel-h" style={{ marginTop: 'var(--space-4)' }}>Received chain ({hops.length})</h4>
    {a.headers?.origin_ip && (
      <div style={{ fontSize: 12, marginBottom: 4 }}>
        Source IP (connecting client): <strong style={{ fontFamily: 'var(--font-mono)' }}>{a.headers.origin_ip}</strong>
        {av && !av.error && (
          av.ip_in_spf === true
            ? <span style={{ color: 'var(--ok)', marginLeft: 8 }}>✓ authorized by {av.domain}'s live SPF record</span>
            : av.ip_in_spf === false
              ? <span style={{ color: 'var(--crit)', marginLeft: 8 }}>⚠ not authorized by {av.domain}'s live SPF record</span>
              : <span style={{ color: 'var(--muted)', marginLeft: 8 }}>— SPF authorization unknown (record uses a/mx/other mechanisms not evaluated)</span>
        )}
      </div>
    )}
    {hops.length > 0 && (
      <table className="table" style={{ fontSize: 12, fontFamily: 'var(--font-mono)' }}>
        <thead><tr><th>#</th><th>From</th><th>By</th><th>IP</th><th>Timestamp</th><th>Delay</th></tr></thead>
        <tbody>
          {hops.map((h, i) => {
            const suspicious = h.delay_seconds != null && h.delay_seconds < -60
            return (
              <tr key={i} style={{ color: suspicious ? 'var(--crit)' : 'inherit' }}>
                <td>{i + 1}</td>
                <td>{h.from || '?'}</td>
                <td>{h.by || '?'}</td>
                <td>{h.ip || '—'}</td>
                <td>{h.timestamp || '—'}</td>
                <td>{h.delay_seconds != null ? `${h.delay_seconds >= 0 ? '+' : ''}${Math.round(h.delay_seconds)}s${suspicious ? ' ⚠' : ''}` : '—'}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    )}

    <DomainAuthCheck
      incidentId={incidentId}
      defaultDomain={av?.domain || (auth.spf_domain || auth.dkim_domain || '').split('@').pop()}
      defaultSelector={auth.dkim_selector || ''}
    />
  </>)

  return (
    <div className="stack" style={{ gap: 'var(--space-4)' }}>
      <div className="panel" style={{ padding: 'var(--space-3)' }}>
        <h2 className="panel-h">Email <span style={{ fontWeight: 400, color: 'var(--muted)', fontSize: 12 }}>· phishing triage</span></h2>
        <FocusHelp style={{ fontSize: 12, color: 'var(--muted)', marginTop: 0 }}>
          Paste raw headers/source, or choose one or more <code>.eml</code>/<code>.msg</code> files — or a single{' '}
          <code>.zip</code> of them to analyze as a batch. Parsing, header inspection, and Safelink decoding all
          happen locally — no URL from the message is ever fetched and no attachment is executed. SPF/DMARC/DKIM
          are additionally checked live against the claimed sender domain's own DNS (skipped under Dark Operation or TLP:RED).
        </FocusHelp>
        {isClosed ? (
          <div style={{ fontSize: 12, color: 'var(--muted)' }} data-email-closed>
            {incidentClosed ? 'Closed incident: past analyses stay readable below. Re-open the incident to analyze email.'
              : 'Read-only: past analyses are below. Analysing email needs the analyst role.'}
          </div>
        ) : <>
        <div role="radiogroup" aria-label="Email source" data-testid="email-mode"
             style={{ display: 'flex', gap: 'var(--space-4)', flexWrap: 'wrap', fontSize: 13, marginBottom: 'var(--space-2)' }}>
          {[['upload', 'Upload or paste'], ['exhibit', 'From a registered exhibit']].map(([v, label]) => (
            <label key={v} style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-1)', cursor: 'pointer' }}>
              <input type="radio" name="email-mode" value={v} checked={mode === v}
                     onChange={() => { setMode(v); setError(null) }} />
              {label}
            </label>
          ))}
        </div>
        {mode === 'upload' ? <>
        <textarea className="input compact" rows={6} value={raw} onChange={e => setRaw(e.target.value)}
                  placeholder="Paste raw email headers or full source here…"
                  style={{ fontFamily: 'var(--font-mono)' }} disabled={busy || files.length > 0} />
        <div style={{ display: 'flex', gap: 'var(--space-2)', alignItems: 'center', marginTop: 'var(--space-2)', flexWrap: 'wrap' }}>
          <input type="file" multiple accept=".eml,.msg,.zip,message/rfc822,application/vnd.ms-outlook,application/zip,text/plain"
                 disabled={busy || !!raw.trim()} onChange={e => setFiles(Array.from(e.target.files || []))} />
          <div style={{ width: 260, maxWidth: '100%' }}>
            <LocalDateTimePicker id="email-acquired" value={acquiredAt} onChange={setAcquiredAt} clearable hint={false}
                                 placeholder="Acquired at (optional)" />
          </div>
          <button className="btn primary" onClick={run} disabled={busy || (!raw.trim() && files.length === 0)}>
            {busy ? 'Analyzing…' : (isBatchUpload ? `Analyze (${files.length})` : 'Analyze')}
          </button>
        </div>
        <UploadProgress progress={up.progress} onCancel={up.cancel} testid="email-upload-progress"
                        limit={up.limit} incidentId={incidentId} />
        <div className="field-hint" data-testid="email-register-hint" style={{ marginTop: 'var(--space-1)' }}>
          Registers first: each message (or the pasted source) is added to Evidence as an <strong>unsealed draft exhibit</strong> —
          hashed, encrypted, custody-logged — and then that exhibit is analysed. A message whose SHA-256 matches an exhibit
          already registered is analysed as that exhibit. Complete and seal the draft in Evidence › Exhibits.
        </div>
        </> : (
          <div className="form-row" style={{ alignItems: 'flex-end' }}>
            <ExhibitPicker incidentId={incidentId} id="email-exhibit" value={exhibitId}
                           onChange={(v) => setExhibitId(v)} maxBytes={MAX_EMAIL_BYTES} maxLabel="25 MiB" reloadKey={exhibitsKey} />
            <div className="field" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn primary" onClick={runExhibit} disabled={busy || !exhibitId}
                      title="Re-hash the exhibit, then analyse it (recorded in its custody log)">
                {busy ? 'Analyzing…' : 'Analyze exhibit'}
              </button>
            </div>
          </div>
        )}
        </>}
        {error && <div className="alert error" role="alert" style={{ marginTop: 'var(--space-2)' }}><span className="alert-icon">!</span><span>{error}</span></div>}
        {note  && <div className="alert info"  role="status" style={{ marginTop: 'var(--space-2)' }}><span className="alert-icon">✓</span><span>{note}</span></div>}
        {batchResult && (
          <div style={{ marginTop: 'var(--space-2)', fontSize: 12 }}>
            <div>
              Batch complete: <strong>{batchResult.analyzed.length}</strong> analyzed
              {batchResult.skipped.length > 0 && <>, <strong>{batchResult.skipped.length}</strong> skipped</>}
              {batchResult.errors.length > 0 && <>, <strong style={{ color: 'var(--crit)' }}>{batchResult.errors.length}</strong> errors</>}.
              {' '}<button className="btn ghost" onClick={() => setBatchFilter(batchResult.batch_id)}>Filter history to this batch</button>
              {batchFilter && <button className="btn ghost" onClick={() => setBatchFilter(null)}>Clear filter</button>}
            </div>
            {(batchResult.skipped.length > 0 || batchResult.errors.length > 0) && (
              <details style={{ marginTop: 4 }}>
                <summary style={{ cursor: 'pointer', color: 'var(--accent)' }}>Skipped / error details</summary>
                {batchResult.skipped.map((s, i) => <div key={`s${i}`} style={{ color: 'var(--muted)' }}>{s}</div>)}
                {batchResult.errors.map((s, i) => <div key={`e${i}`} style={{ color: 'var(--crit)' }}>{s}</div>)}
              </details>
            )}
          </div>
        )}
      </div>

      {a && (
        <div className="panel" style={{ padding: 'var(--space-3)' }}>
          {/* Verdict banner */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', flexWrap: 'wrap' }}>
            <span style={{ background: VERDICT_COLOR[a.verdict], color: '#000', fontWeight: 700,
                           padding: '4px 12px', borderRadius: 'var(--radius)', textTransform: 'uppercase' }}>
              {a.verdict} · {a.score}
            </span>
            <div style={{ minWidth: 0 }}>
              <div style={{ fontWeight: 600 }}>{a.subject || '(no subject)'}</div>
              <div style={{ fontSize: 12, color: 'var(--muted)', fontFamily: 'var(--font-mono)' }}>
                {a.from_display ? `${a.from_display} ` : ''}&lt;{a.from_addr || '?'}&gt;
              </div>
            </div>
            <div style={{ marginLeft: 'auto', display: 'flex', gap: 'var(--space-2)', flexWrap: 'wrap' }}>
              <button className="btn ghost" disabled={busy || isClosed || !hopImport.importable || hopsOnTimeline}
                      title={CLOSED_TITLE} onClick={() => act(() => api.importEmailHops(incidentId, a.id, hopLink), 'Hops imported to Timeline.')}>
                {hopsOnTimeline ? 'Hops on Timeline ✓' : hopsMarked ? 'Re-import missing hops' : 'Import hops → Timeline'}</button>
              {!hopsOnTimeline && hopImport.importable > 0 && (
                <label className="tl-key-toggle" title="Each hop whose relay host names a registered entity is linked to it (an annotation; the host stays as recorded)">
                  <input type="checkbox" checked={hopLink} onChange={(e) => setHopLink(e.target.checked)}
                         disabled={busy || isClosed} data-testid="email-hops-link-entities" />
                  Link to entities by host
                </label>
              )}
              {/* G3 — new analyses already are of an exhibit; "Register as exhibit" is for older ones only */}
              {!a.analyser_version && (
                <button className="btn ghost" disabled={busy || isClosed || !!a.evidence_id} title={CLOSED_TITLE || EXHIBIT_HINT}
                        data-testid="email-legacy-register"
                        onClick={() => act(() => api.mintEmailEvidence(incidentId, a.id), 'Registered as exhibit.')}>
                  {a.evidence_id ? 'Registered as exhibit ✓' : 'Register as exhibit'}</button>
              )}
            </div>
          </div>

          <div style={{ marginTop: 'var(--space-3)' }}>
            <RunRecord testid="email-run-record"
                       evidenceIdentifier={a.evidence_identifier} evidenceSealed={a.evidence_sealed}
                       inputSha256={a.input_sha256} analyserName={a.analyser_name} analyserVersion={a.analyser_version}
                       exhibitLink={a.exhibit_link} at={a.created_at} by={a.created_by} offsetNote={EMAIL_OFFSET_NOTE} />
          </div>

          {/* Message summary — the fields analysts hunt for first, all in one place */}
          <div style={{ display: 'grid', gridTemplateColumns: 'auto 1fr', columnGap: 'var(--space-3)', rowGap: 4,
                        fontSize: 12, marginTop: 'var(--space-3)', maxWidth: 640 }}>
            <div style={{ color: 'var(--muted)' }}>Subject</div>
            <div>{a.subject || '(no subject)'}</div>
            <div style={{ color: 'var(--muted)' }}>Sender</div>
            <div style={{ fontFamily: 'var(--font-mono)' }}>{a.from_display ? `${a.from_display} ` : ''}&lt;{a.from_addr || '?'}&gt;</div>
            <div style={{ color: 'var(--muted)' }}>Recipient</div>
            <div style={{ fontFamily: 'var(--font-mono)' }}>{a.headers?.notable?.To || '—'}</div>
            <div style={{ color: 'var(--muted)' }}>Date</div>
            <div>{a.date_hdr || '—'}</div>
            <div style={{ color: 'var(--muted)' }}>Source IP</div>
            <div style={{ fontFamily: 'var(--font-mono)' }}>{a.headers?.origin_ip || '—'}</div>
          </div>

          {/* Email preview — sanitized + rendered inside a fully sandboxed, offline iframe */}
          {(a.body_text || a.body_html) && (
            <>
              <h4 className="panel-h" style={{ marginTop: 'var(--space-4)', display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
                Email preview
                {a.body_html && (
                  <button className="btn ghost" style={{ fontWeight: 400 }}
                          onClick={() => setShowHtmlPreview(v => !v)}>
                    {showHtmlPreview ? 'Show plain text' : 'Show sanitized HTML'}
                  </button>
                )}
              </h4>
              {showHtmlPreview && a.body_html ? (
                <>
                  <p style={{ fontSize: 11, color: 'var(--dim)', marginTop: 0 }}>
                    Sanitized (scripts/styles/on-handlers/remote images all stripped server-side) and rendered in a
                    fully sandboxed iframe — nothing here can execute or phone home. Inline images embedded in the
                    message itself may still appear; nothing is ever fetched from a remote host.
                  </p>
                  <iframe
                    title="Email preview (sanitized, offline)"
                    sandbox=""
                    srcDoc={buildPreviewDoc(a.body_html)}
                    style={{ width: '100%', height: 420, border: '1px solid var(--border)', borderRadius: 'var(--radius)', background: '#fff' }}
                  />
                </>
              ) : (
                <pre style={{ fontFamily: 'var(--font-mono)', fontSize: 12, whiteSpace: 'pre-wrap', wordBreak: 'break-word',
                              border: '1px solid var(--border)', borderRadius: 'var(--radius)', padding: 'var(--space-2)',
                              maxHeight: 420, overflow: 'auto' }}>
                  {a.body_text || '(no plain-text body found — try the sanitized HTML view)'}
                </pre>
              )}
            </>
          )}

          {/* Full raw headers */}
          {a.raw_headers && (
            <details style={{ marginTop: 'var(--space-3)' }}>
              <summary style={{ cursor: 'pointer', color: 'var(--accent)', fontSize: 12 }}>Full raw headers</summary>
              <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 4 }}>
                <button className="btn ghost"
                        onClick={() => navigator.clipboard?.writeText(a.raw_headers)}>Copy</button>
              </div>
              <pre style={{ fontFamily: 'var(--font-mono)', fontSize: 11, whiteSpace: 'pre-wrap', wordBreak: 'break-all',
                            background: 'var(--bg-alt, transparent)', border: '1px solid var(--border)',
                            borderRadius: 'var(--radius)', padding: 'var(--space-2)', maxHeight: 400, overflow: 'auto' }}>
                {a.raw_headers}
              </pre>
            </details>
          )}

          <SeenBefore seen={seen} />
          {!isClosed && (a.verdict === 'red' || a.verdict === 'amber') && (
            <div style={{ marginTop: 'var(--space-3)' }}>
              <button type="button" className="btn primary" disabled={busy} onClick={() => setContainOpen(true)}>Contain…</button>
              <span style={{ marginLeft: 'var(--space-2)', fontSize: 12, color: 'var(--muted)' }}>
                Promote the indicators and create the containment actions in one step.
              </span>
            </div>
          )}
          {containOpen && (
            <ContainDialog incidentId={incidentId} analysis={a} onClose={() => setContainOpen(false)}
                           onDone={(updated) => { setAnalysis(updated); loadHistory() }} />
          )}

          {/* Findings */}
          <h4 className="panel-h" style={{ marginTop: 'var(--space-4)' }}>Findings ({(a.findings || []).length})</h4>
          {(a.findings || []).length === 0
            ? <div style={{ color: 'var(--muted)', fontSize: 13 }}>No risk signals fired.</div>
            : (a.findings || []).map((f, i) => (
              <div key={i} style={{ display: 'flex', gap: 'var(--space-2)', padding: '4px 0', borderBottom: '1px solid var(--border)' }}>
                <span style={{ color: SEV_COLOR[f.severity] || 'var(--muted)', fontWeight: 700, fontSize: 11, minWidth: 56 }}>{f.severity}</span>
                <span style={{ fontSize: 12, color: 'var(--dim)', minWidth: 72 }}>{f.layer}</span>
                <span style={{ fontSize: 13 }}><strong>{f.title}.</strong> {f.detail}</span>
              </div>
            ))}

          {!focus && authBlock}

          {/* URLs */}
          <h4 className="panel-h" style={{ marginTop: 'var(--space-4)' }}>URLs ({(a.urls || []).length})</h4>
          {(a.urls || []).length > 0 && (
            <>
              <table className="table" style={{ fontSize: 12 }}>
                <thead><tr><th></th><th>Defanged URL</th><th>Host</th><th>Promote as</th><th>Link text</th></tr></thead>
                <tbody>
                  {a.urls.map((u, i) => {
                    const realHost = u.safelink_host || u.host
                    return (
                      <tr key={i}>
                        <td><input type="checkbox" checked={!!pickedUrls[u.url]}
                                   onChange={e => setPickedUrls(p => ({ ...p, [u.url]: e.target.checked }))} /></td>
                        <td style={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                          {u.defanged}
                          <SeenBadge hits={seenByRow.url[i]} />
                          {u.safelink_target && (
                            <div style={{ color: 'var(--med)', marginTop: 2 }}>
                              Safelink → <span style={{ color: 'inherit' }}>{u.safelink_target.replace(/^http/i, 'hxxp').replace(/\./g, '[.]')}</span>
                            </div>
                          )}
                        </td>
                        <td>{realHost || '—'}{u.display_host && u.display_host !== realHost ? <span style={{ color: 'var(--crit)' }}> ≠ {u.display_host}</span> : ''}</td>
                        <td>{PROMOTE_AS[u.ioc_type] || '—'}</td>
                        <td style={{ color: 'var(--muted)' }}>{u.display_text || ''}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
              <label style={{ fontSize: 12, display: 'block', marginTop: 4 }}>
                <input type="checkbox" checked={!!pickedUrls.__origin__}
                       onChange={e => setPickedUrls(p => ({ ...p, __origin__: e.target.checked }))} disabled={!a.headers?.origin_ip} />
                {' '}also promote originating IP{a.headers?.origin_ip ? ` (${a.headers.origin_ip})` : ''}
              </label>
              <button className="btn" style={{ marginTop: 'var(--space-2)' }} disabled={busy || isClosed} title={CLOSED_TITLE}
                      onClick={() => act(() => api.promoteEmailIocs(incidentId, a.id, urlIocPayload()), 'Selected indicators promoted to IOCs.')}>
                Promote selected → IOC
              </button>
            </>
          )}

          {/* Attachments */}
          <h4 className="panel-h" style={{ marginTop: 'var(--space-4)' }}>Attachments ({(a.attachments || []).length})</h4>
          {(a.attachments || []).length > 0 && (
            <table className="table" style={{ fontSize: 12 }}>
              <thead><tr><th>Filename</th><th>Declared</th><th>True type</th><th>Size</th><th>SHA-256</th><th></th></tr></thead>
              <tbody>
                {a.attachments.map((at, i) => {
                  const mismatch = at.declared_type && at.true_type && at.declared_type !== at.true_type
                  return (
                    <tr key={i}>
                      <td>{at.filename}<SeenBadge hits={seenByRow.attachment[i]} /></td>
                      <td>{at.declared_type}</td>
                      <td style={{ color: mismatch ? 'var(--crit)' : 'inherit' }}>{at.true_type}</td>
                      <td>{at.size}</td>
                      <td style={{ fontFamily: 'var(--font-mono)' }}>{(at.sha256 || '').slice(0, 12)}…</td>
                      <td>{at.artifact_id
                        ? <span style={{ color: 'var(--ok)' }}>extracted ✓</span>
                        : <button className="btn ghost" disabled={busy || isClosed} title={CLOSED_TITLE}
                                  onClick={() => act(() => api.extractEmailAttachment(incidentId, a.id, i), 'Attachment extracted to quarantine Artifact.')}>Extract → Artifact</button>}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}

          {focus && (
            <details key={a.id} open={authWarn} style={{ marginTop: 'var(--space-4)' }} data-focus-details="email-auth">
              <summary className="panel-h" style={{ cursor: 'pointer' }}>
                Authentication &amp; received chain
                {authWarn && <span style={{ color: 'var(--crit)' }} title="A check in here failed or was flagged"> ⚠</span>}
                <span style={{ fontWeight: 400, color: 'var(--muted)', fontSize: 12 }}> · SPF/DKIM/DMARC, hops, domain check</span>
              </summary>
              {authBlock}
            </details>
          )}

          <HuntingQueries key={a.id} incidentId={incidentId} analysisId={a.id} />
        </div>
      )}

      {/* History */}
      {!batchFilter && <FocusFold {...histFold} count={history.length} label="previous analyses" />}
      {history.length > 0 && !historyFolded && (
        <div className="panel" style={{ padding: 'var(--space-3)' }}>
          <h4 className="panel-h" style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
            Previous analyses
            {batchFilter && (
              <span style={{ fontWeight: 400, fontSize: 12, color: 'var(--muted)' }}>
                · filtered to batch {batchFilter.slice(0, 8)}
                <button className="btn ghost" style={{ marginLeft: 6 }} onClick={() => setBatchFilter(null)}>clear</button>
              </span>
            )}
          </h4>
          <div className="table-scroll">
          <table className="table" style={{ fontSize: 12 }}>
            <thead><tr><th>When</th><th>Verdict</th><th>From</th><th>Subject</th><th>Exhibit</th></tr></thead>
            <tbody>
              {history.filter(h => !batchFilter || h.batch_id === batchFilter).map(h => (
                <tr key={h.id} style={{ cursor: 'pointer' }} onClick={() => open(h.id)} data-testid="email-history-row">
                  <td>{formatLocal(h.created_at)}</td>
                  <td><span style={{ color: VERDICT_COLOR[h.verdict], fontWeight: 700 }}>{h.verdict} · {h.score}</span></td>
                  <td style={{ fontFamily: 'var(--font-mono)' }}>{h.from_addr || '—'}</td>
                  <td>{h.subject || '(no subject)'}</td>
                  <td style={{ whiteSpace: 'nowrap' }}>
                    {h.evidence_identifier
                      ? <><span style={{ fontFamily: 'var(--font-mono)' }}>⛁ {h.evidence_identifier}</span>{h.evidence_sealed === false && <> <DraftBadge /></>}</>
                      : <span style={{ color: 'var(--dim)' }}>—</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        </div>
      )}
    </div>
  )
}

// ─── Email preview document ──────────────────────────────────────────────────
// `html` is already sanitized server-side (nh3 — no script/style/on*/remote
// img survives). This CSP is a second, independent layer on top of that, and
// the frontend also renders it inside an `iframe sandbox=""` (blocks script
// execution, forms, popups, top navigation entirely) -- three layers, not one,
// because email HTML is the most hostile input this app ever displays.

// ─── P1 — Seen before ─────────────────────────────────────────────────────────
// docs/phishing-fast-path-slices.md. The API picks, matches and orders the hits; this only shows them.

const SEEN_SOURCE = {
  sender: 'Sender', reply_to: 'Reply-To', return_path: 'Return-Path', origin_ip: 'Origin IP',
  x_originating_ip: 'X-Originating-IP', attachment: 'Attachment', url: 'Link', url_host: 'Link host',
}
const strongHit = (h) => h.ioc_malicious || h.triage_state === 'confirmed'
const shown = (type, v) => (['url', 'domain', 'ip', 'email'].includes(type)
  ? v.replace(/^http/i, 'hxxp').replace(/\./g, '[.]') : v)

// The hits for each urls[] / attachments[] row, by index.
function rowHits(data) {
  const out = { url: {}, attachment: {} }
  for (const it of data?.items || []) {
    for (const w of it.sources) {
      const kind = w.source === 'attachment' ? 'attachment' : (w.source === 'url' || w.source === 'url_host') ? 'url' : null
      if (kind && w.ref != null) out[kind][w.ref] = [...(out[kind][w.ref] || []), ...it.hits]
    }
  }
  return out
}

function HitRef({ h }) {
  return (
    <span style={{ whiteSpace: 'nowrap' }}>
      <Link to={`/incidents/${h.incident_id}/iocs`}>{h.ref}</Link>
      {' '}({labelOf('triage_state', h.triage_state)}{h.ioc_malicious ? ' · IOC malicious' : ''})
    </span>
  )
}

function SeenBefore({ seen }) {
  if (!seen) return null
  if (seen.loading) return <div style={{ color: 'var(--muted)', fontSize: 12, marginTop: 'var(--space-3)' }}>Checking earlier incidents…</div>
  if (seen.failed)  return <div style={{ color: 'var(--dim)', fontSize: 12, marginTop: 'var(--space-3)' }}>Couldn’t check earlier incidents.</div>
  const { items = [], summary } = seen.data || {}
  if (!items.length) return null
  const strong = summary.confirmed > 0 || summary.malicious_iocs > 0
  const tone = strong ? SEV_PALETTE.critical : null
  return (
    <div role="status" style={{
      marginTop: 'var(--space-3)', padding: 'var(--space-2) var(--space-3)', borderRadius: 'var(--radius)', fontSize: 13,
      background: tone ? tone.bg : 'var(--surface-2)', border: `1px solid ${tone ? tone.border : 'var(--border)'}`,
    }}>
      <div style={{ fontWeight: 700, color: tone ? tone.text : 'var(--text)', marginBottom: 4 }}>
        ⋈ Seen before in {summary.incidents} earlier incident{summary.incidents === 1 ? '' : 's'}
        {summary.confirmed > 0 && ` · ${summary.confirmed} confirmed`}
        {summary.false_positive > 0 && ` · ${summary.false_positive} false or benign positive`}
      </div>
      {items.map((it) => (
        <div key={`${it.type}:${it.value}`} style={{ padding: '2px 0', wordBreak: 'break-all' }}>
          <span style={{ color: 'var(--muted)' }}>
            {[...new Set(it.sources.map(w => `${SEEN_SOURCE[w.source] || w.source}${w.ref != null ? ` ${w.ref + 1}` : ''}`))].join(', ')}
          </span>
          {' '}<span style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}>{shown(it.type, it.value)}</span>
          {' — '}
          {it.hits.slice(0, 3).map((h, j) => <span key={h.ioc_id}>{j > 0 && ', '}<HitRef h={h} /></span>)}
          {it.hits.length > 3 && <span style={{ color: 'var(--muted)' }}> +{it.hits.length - 3} more</span>}
        </div>
      ))}
    </div>
  )
}

function SeenBadge({ hits }) {
  if (!hits?.length) return null
  const refs = [...new Set(hits.map(h => h.ref))]
  const strong = hits.some(strongHit)
  return (
    <span title={`Seen in ${refs.join(', ')}`} style={{
      marginLeft: 6, fontSize: 11, fontFamily: 'var(--font-body)', whiteSpace: 'nowrap',
      color: strong ? SEV_PALETTE.critical.text : 'var(--muted)',
    }}>⋈ {refs.length}</span>
  )
}

// ─── P2 — Scope in Defender ───────────────────────────────────────────────────
// The API builds (and escapes) every query; this shows them. Fetched only when opened: each fetch is audited.

function HuntingQueries({ incidentId, analysisId }) {
  const [open, setOpen]     = useState(false)
  const [days, setDays]     = useState(30)
  const [state, setState]   = useState(null)   // null | {loading} | {error} | {data}
  const [copied, setCopied] = useState(null)   // query id, or 'failed:<id>'

  useEffect(() => {
    if (!open) return
    let live = true
    setState({ loading: true })
    api.getEmailHuntingQueries(incidentId, analysisId, days)
      .then(r => { if (live) setState({ data: r }) })
      .catch(e => { if (live) setState({ error: e.message || 'Could not build the queries' }) })
    return () => { live = false }
  }, [open, days, incidentId, analysisId])

  async function copy(q) {
    try { await navigator.clipboard.writeText(q.kql); setCopied(q.id) }
    catch { setCopied(`failed:${q.id}`) }
  }

  const d = state?.data
  return (
    <details style={{ marginTop: 'var(--space-4)' }} onToggle={e => setOpen(e.currentTarget.open)}>
      <summary className="panel-h" style={{ cursor: 'pointer' }}>
        Scope in Defender <span style={{ fontWeight: 400, color: 'var(--muted)', fontSize: 12 }}>· Advanced Hunting queries</span>
      </summary>
      <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', margin: 'var(--space-2) 0', fontSize: 12, flexWrap: 'wrap' }}>
        <label htmlFor="hunt-days" style={{ color: 'var(--muted)' }}>Look back</label>
        <select id="hunt-days" className="select compact" value={days} onChange={e => setDays(Number(e.target.value))}>
          {[7, 14, 30].map(n => <option key={n} value={n}>{n} days</option>)}
        </select>
        <span style={{ color: 'var(--muted)' }}>
          Run in Defender XDR → Hunting → Advanced hunting. FENRIR runs nothing. The email tables are empty without Defender for Office 365.
        </span>
      </div>
      {state?.loading && <div style={{ color: 'var(--muted)', fontSize: 12 }}>Building queries…</div>}
      {state?.error && <div className="alert error" role="alert"><span className="alert-icon">!</span><span>{state.error}</span></div>}
      {d && d.queries.map(q => (
        <div key={q.id} style={{ marginBottom: 'var(--space-3)' }}>
          <div style={{ display: 'flex', alignItems: 'baseline', gap: 'var(--space-2)', flexWrap: 'wrap' }}>
            <strong style={{ fontSize: 13 }}>{q.title}</strong>
            <span className="pill pill-gray">{q.requires}</span>
            <button type="button" className="btn ghost" style={{ marginLeft: 'auto' }} onClick={() => copy(q)}
                    aria-label={`Copy query: ${q.title}`}>
              {copied === q.id ? 'Copied ✓' : 'Copy'}
            </button>
            {copied === `failed:${q.id}` && (
              <span role="alert" style={{ fontSize: 12, color: 'var(--crit)' }}>Couldn’t copy — select the query and copy it by hand.</span>
            )}
          </div>
          <div style={{ fontSize: 12, color: 'var(--muted)', margin: '2px 0 4px' }}>{q.purpose}</div>
          <pre style={{ fontFamily: 'var(--font-mono)', fontSize: 11, whiteSpace: 'pre', overflow: 'auto', maxHeight: 260,
                        background: 'var(--surface-2)', border: '1px solid var(--border)', borderRadius: 'var(--radius)',
                        padding: 'var(--space-2)', margin: 0 }}>{q.kql}</pre>
        </div>
      ))}
      {d && d.skipped.length > 0 && (
        <div style={{ fontSize: 12, color: 'var(--muted)' }}>
          Not built: {d.skipped.map(sk => `${sk.id} (${sk.reason})`).join(' · ')}
        </div>
      )}
      {d && d.omitted_values > 0 && (
        <div style={{ fontSize: 12, color: 'var(--muted)' }}>
          {d.omitted_values} value{d.omitted_values === 1 ? '' : 's'} left out (too long, or past 50 per list).
        </div>
      )}
    </details>
  )
}

// ─── P3 — Contain from the analysis ───────────────────────────────────────────
// The API works out the plan (what to suggest and why) and creates everything; this only lets the
// analyst tick items and shows the result.

const CONTAIN_GROUPS = [
  ['Message', ['message']], ['Sender', ['sender', 'sender_domain', 'reply_to']],
  ['Links', ['url']], ['Attachments', ['attachment']], ['Origin', ['origin_ip']],
]
const itemKey = (i) => `${i.kind}:${i.ref ?? ''}`

function ContainDialog({ incidentId, analysis, onClose, onDone }) {
  const [items, setItems]   = useState(null)
  const [picked, setPicked] = useState({})
  const [busy, setBusy]     = useState(false)
  const [error, setError]   = useState(null)
  const [result, setResult] = useState(null)
  const [dlError, setDlError] = useState(null)
  const [users, setUsers]   = useState([])
  const [assigneeId, setAssigneeId] = useState('')
  const dialogRef = useRef(null)
  useDialogFocus(dialogRef, () => { if (!busy) onClose() })

  useEffect(() => {
    let live = true
    api.getEmailContainmentPlan(incidentId, analysis.id)
      .then(r => {
        if (!live) return
        setItems(r.items)
        setPicked(Object.fromEntries(r.items.map(i => [itemKey(i), i.suggested && !i.existing_action_id])))
      })
      .catch(e => { if (live) setError(e.message || 'Could not load the plan') })
    return () => { live = false }
  }, [incidentId, analysis.id])

  // Users who can see this incident (the API checks the assignee again).
  useEffect(() => {
    let live = true
    api.listAssignableUsers(incidentId).then(u => { if (live) setUsers(u || []) }).catch(() => {})
    return () => { live = false }
  }, [incidentId])

  const chosen = (items || []).filter(i => picked[itemKey(i)] && !i.existing_action_id)

  async function confirm() {
    setBusy(true); setError(null)
    try {
      const r = await api.containEmail(incidentId, analysis.id, chosen.map(i => ({ kind: i.kind, ref: i.ref })),
                                       assigneeId || null)
      setResult(r)
      onDone(r.analysis)
    } catch (e) { setError(e.message || 'Containment failed') } finally { setBusy(false) }
  }

  async function download(fmt) {
    setDlError(null)
    try { await api.exportIocs(incidentId, fmt, { ioc_id: result.ioc_ids }) }
    catch (e) { setDlError(e.message || 'Download failed') }
  }

  const created = result ? result.actions.filter(x => x.status === 'created').length : 0
  return (
    <div className="modal-backdrop">
      <div className="modal" ref={dialogRef} role="dialog" aria-modal="true" aria-labelledby="contain-title" style={{ maxWidth: 720 }}>
        <div className="modal-head">
          <h2 id="contain-title">Contain this email</h2>
          <button type="button" className="modal-close" onClick={onClose} disabled={busy} aria-label="Close">×</button>
        </div>
        <div className="modal-body">
          {!result && (
            <p style={{ fontSize: 12, color: 'var(--muted)', marginTop: 0 }}>
              Each ticked item becomes an IOC and an open containment action on <strong>Respond</strong>. FENRIR only records
              them: carry them out in Defender or Exchange, then mark them done. Links are pre-ticked only when an earlier
              incident confirmed them — check a link isn’t a legitimate site (yours, Microsoft’s, a vendor’s) before ticking it.
            </p>
          )}
          {items && !result && (
            <div className="field" style={{ marginBottom: 'var(--space-3)', maxWidth: 320 }}>
              <label className="field-label" htmlFor="contain-assignee">Assign the actions to</label>
              <select id="contain-assignee" className="select compact" value={assigneeId} disabled={busy}
                      onChange={e => setAssigneeId(e.target.value)}>
                <option value="">Nobody yet</option>
                {users.map(u => <option key={u.id} value={u.id}>{u.username}</option>)}
              </select>
            </div>
          )}
          {!items && !error && <div style={{ color: 'var(--muted)', fontSize: 13 }}>Loading the plan…</div>}
          {items && !result && CONTAIN_GROUPS.map(([label, kinds]) => {
            const rows = items.filter(i => kinds.includes(i.kind))
            if (!rows.length) return null
            return (
              <fieldset key={label} style={{ border: 0, padding: 0, margin: '0 0 var(--space-3)' }}>
                <legend className="panel-h" style={{ fontSize: 13 }}>{label}</legend>
                {rows.map(i => {
                  const k = itemKey(i)
                  const done = !!i.existing_action_id
                  return (
                    <label key={`${k}:${i.template_id}`} style={{ display: 'flex', gap: 'var(--space-2)', padding: '3px 0', fontSize: 13, alignItems: 'baseline' }}>
                      <input type="checkbox" checked={done || !!picked[k]} disabled={done || busy}
                             onChange={e => setPicked(p => ({ ...p, [k]: e.target.checked }))} />
                      <span style={{ minWidth: 0 }}>
                        <strong>{i.title}</strong>{' '}
                        <span style={{ fontFamily: 'var(--font-mono)', fontSize: 12, wordBreak: 'break-all' }}>
                          {i.value ? shown(i.ioc_type, i.value) : 'this message, for every recipient'}
                        </span>
                        <div style={{ fontSize: 12, color: done ? 'var(--ok)' : 'var(--muted)' }}>
                          {done ? 'Already has this action on Respond.' : i.reason}
                        </div>
                      </span>
                    </label>
                  )
                })}
              </fieldset>
            )
          })}
          {result && (
            <div role="status" style={{ fontSize: 13 }}>
              <p style={{ marginTop: 0 }}>
                <strong>{result.iocs_created + result.iocs_existing} IOC{result.iocs_created + result.iocs_existing === 1 ? '' : 's'}</strong>
                {' '}({result.iocs_created} new) · <strong>{created} action{created === 1 ? '' : 's'} created</strong>
                {result.actions.length > created && ` · ${result.actions.length - created} already there`}
                {' · '}<Link to={`/incidents/${incidentId}/containment`}>Open Respond</Link>
              </p>
              {result.ioc_ids.length > 0 && (
                <div style={{ display: 'flex', gap: 'var(--space-2)', flexWrap: 'wrap', alignItems: 'center' }}>
                  <span style={{ color: 'var(--muted)', fontSize: 12 }}>These IOCs for Defender (action Block execution):</span>
                  <button type="button" className="btn ghost" onClick={() => download('mde-csv')}>Download CSV</button>
                  <button type="button" className="btn ghost" onClick={() => download('mde-json')}>Download JSON</button>
                </div>
              )}
              {dlError && <div className="alert error" role="alert"><span className="alert-icon">!</span><span>{dlError}</span></div>}
            </div>
          )}
          {error && <div className="alert error" role="alert"><span className="alert-icon">!</span><span>{error}</span></div>}
        </div>
        <div className="modal-foot">
          {result
            ? <button type="button" className="btn primary" onClick={onClose}>Done</button>
            : <>
                <button type="button" className="btn ghost" onClick={onClose} disabled={busy}>Cancel</button>
                <button type="button" className="btn primary" onClick={confirm} disabled={busy || !chosen.length}>
                  {busy ? 'Creating…' : `Create ${chosen.length} action${chosen.length === 1 ? '' : 's'}`}
                </button>
              </>}
        </div>
      </div>
    </div>
  )
}

function buildPreviewDoc(html) {
  return `<!doctype html><html><head><meta charset="utf-8">` +
    `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline';">` +
    `<style>
      body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;font-size:14px;line-height:1.5;
           color:#1a1a1a;background:#fff;padding:16px;word-break:break-word;max-width:720px;margin:0 auto;}
      p{margin:0 0 1em;} h1,h2,h3,h4,h5,h6{margin:0.6em 0 0.4em;}
      table{border-collapse:collapse;} td,th{padding:2px 4px;}
      img{max-width:100%;height:auto;}
      a{color:#1a56db;}
      blockquote{margin:0 0 1em;padding-left:12px;border-left:3px solid #ddd;color:#555;}
    </style>` +
    `</head><body>${html}</body></html>`
}

// ─── Authentication badge ────────────────────────────────────────────────────

const AUTH_BADGE_COLOR = { pass: 'var(--ok)', fail: 'var(--crit)', softfail: 'var(--med)', neutral: 'var(--muted)', none: 'var(--dim)' }

function AuthBadge({ value }) {
  const v = (value || 'none').toLowerCase()
  return (
    <span style={{
      color: AUTH_BADGE_COLOR[v] || 'var(--muted)', fontWeight: 700, textTransform: 'uppercase', fontSize: 11,
    }}>
      {value || '—'}
    </span>
  )
}

// ─── Live-DNS badges (automatic cross-check vs. the header's own claim) ─────
// `av` is the analysis's `auth_verified` blob -- null if a domain couldn't be
// determined, or `{error}` if the lookup timed out/failed. Tri-state: true
// (green), false (red), null/undetermined (muted) -- never guessed.

function LiveBadge({ tone, label, title }) {
  const color = tone === true ? 'var(--ok)' : tone === false ? 'var(--crit)' : 'var(--muted)'
  return <span title={title} style={{ color, fontWeight: 700, fontSize: 11 }}>{label}</span>
}

function LiveSpfBadge({ av }) {
  if (!av) return <LiveBadge tone={null} label="—" />
  if (av.error) return <LiveBadge tone={null} label="N/A" title={av.error} />
  if (!av.spf?.found) return <LiveBadge tone={false} label="NO RECORD" title={av.spf?.verdict} />
  if (av.ip_in_spf === true) return <LiveBadge tone={true} label="IP AUTHORIZED" />
  if (av.ip_in_spf === false) return <LiveBadge tone={false} label="IP NOT AUTHORIZED" />
  return <LiveBadge tone={null} label="RECORD FOUND" title="Source IP authorization couldn't be evaluated (a/mx/other mechanisms)." />
}

function LiveDkimBadge({ av }) {
  if (!av || !av.dkim) return <LiveBadge tone={null} label="—" title="No DKIM selector available to check." />
  return <LiveBadge tone={av.dkim.found} label={av.dkim.found ? 'KEY FOUND' : 'NOT FOUND'} title={av.dkim.verdict} />
}

function LiveDmarcBadge({ av }) {
  if (!av) return <LiveBadge tone={null} label="—" />
  if (av.error) return <LiveBadge tone={null} label="N/A" title={av.error} />
  if (!av.dmarc?.found) return <LiveBadge tone={false} label="NO RECORD" title={av.dmarc?.verdict} />
  const enforced = /^(reject|quarantine)$/i.test(av.dmarc.fields?.p || '')
  return <LiveBadge tone={enforced ? true : null} label={enforced ? 'ENFORCED' : 'MONITOR ONLY'} title={av.dmarc.verdict} />
}

// ─── Domain auth check (manual mode — live SPF/DMARC, optional DKIM) ────────
// SPF/DMARC come from a live DNS lookup; DKIM requires a selector, which
// can't be discovered from a bare domain — pre-filled from the parsed
// email's own DKIM-Signature when one was found, otherwise left blank for
// the analyst to supply if they know it from elsewhere.

function DomainAuthCheck({ incidentId, defaultDomain, defaultSelector }) {
  const [domain,   setDomain]   = useState(defaultDomain || '')
  const [selector, setSelector] = useState(defaultSelector || '')
  const [busy,   setBusy]   = useState(false)
  const [error,  setError]  = useState(null)
  const [result, setResult] = useState(null)
  const { withConfirm, dialog } = useOutboundConfirm()

  useEffect(() => { if (defaultDomain) setDomain(defaultDomain) }, [defaultDomain])
  useEffect(() => { if (defaultSelector) setSelector(defaultSelector) }, [defaultSelector])

  const run = async () => {
    if (!domain.trim()) return
    setBusy(true); setError(null); setResult(null)
    try {
      setResult(await withConfirm(c => api.checkEmailDomain(incidentId, domain.trim(), selector.trim() || undefined, c)))
    } catch (e) {
      if (!e.cancelled) setError(e.message || 'Check failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="panel" style={{ padding: 'var(--space-3)', marginTop: 'var(--space-4)' }}>
      {dialog}
      <h4 className="panel-h" style={{ marginTop: 0 }}>Domain auth check <span style={{ fontWeight: 400, color: 'var(--muted)', fontSize: 12 }}>· live SPF/DMARC, manual mode</span></h4>
      <div style={{ display: 'flex', gap: 'var(--space-2)', flexWrap: 'wrap', alignItems: 'center' }}>
        <input className="input" style={{ maxWidth: 220 }} placeholder="domain.com"
               value={domain} onChange={e => setDomain(e.target.value)} disabled={busy} />
        <input className="input" style={{ maxWidth: 180 }} placeholder="DKIM selector (optional)"
               value={selector} onChange={e => setSelector(e.target.value)} disabled={busy} />
        <button className="btn primary" onClick={run} disabled={busy || !domain.trim()}>
          {busy ? 'Checking…' : 'Check'}
        </button>
      </div>
      <p style={{ fontSize: 11, color: 'var(--dim)', marginTop: 4, marginBottom: 0 }}>
        DKIM can't be checked from a domain alone — its selector only exists in an already-signed
        email's header. Leave it blank to check SPF/DMARC only.
      </p>

      {error && <div className="alert error" role="alert" style={{ marginTop: 'var(--space-2)' }}><span className="alert-icon">!</span><span>{error}</span></div>}

      {result && (
        <div style={{ marginTop: 'var(--space-3)', display: 'flex', gap: 'var(--space-3)', flexWrap: 'wrap' }}>
          <div style={{ minWidth: 260, flex: 1 }}>
            <div style={{ fontWeight: 600, fontSize: 12, marginBottom: 4 }}>SPF</div>
            {result.spf.found ? (
              <>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: 11, wordBreak: 'break-all', color: 'var(--muted)' }}>{result.spf.record}</div>
                <div style={{ fontSize: 12, marginTop: 4 }}>{result.spf.verdict}</div>
                {result.spf.multiple_records && (
                  <div style={{ fontSize: 12, color: 'var(--high)', marginTop: 2 }}>⚠ Multiple SPF records found — invalid per RFC 7208.</div>
                )}
                {result.spf.includes?.length > 0 && (
                  <details style={{ marginTop: 4 }}>
                    <summary style={{ cursor: 'pointer', color: 'var(--accent)', fontSize: 11 }}>Includes ({result.spf.includes.length})</summary>
                    {result.spf.includes.map((inc, i) => (
                      <div key={i} style={{ fontSize: 11, marginTop: 4, paddingLeft: 8, borderLeft: '1px solid var(--border)' }}>
                        <strong>{inc.domain}</strong>: {inc.verdict}
                      </div>
                    ))}
                  </details>
                )}
              </>
            ) : (
              <div style={{ fontSize: 12, color: 'var(--high)' }}>{result.spf.verdict}</div>
            )}
          </div>

          <div style={{ minWidth: 260, flex: 1 }}>
            <div style={{ fontWeight: 600, fontSize: 12, marginBottom: 4 }}>DMARC</div>
            {result.dmarc.found ? (
              <>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: 11, wordBreak: 'break-all', color: 'var(--muted)' }}>{result.dmarc.record}</div>
                <div style={{ fontSize: 12, marginTop: 4 }}>{result.dmarc.verdict}</div>
                {result.dmarc.fields?.rua && <div style={{ fontSize: 11, color: 'var(--dim)', marginTop: 2 }}>Aggregate reports: {result.dmarc.fields.rua}</div>}
              </>
            ) : (
              <div style={{ fontSize: 12, color: 'var(--high)' }}>{result.dmarc.verdict}</div>
            )}
          </div>

          {result.dkim && (
            <div style={{ minWidth: 260, flex: 1 }}>
              <div style={{ fontWeight: 600, fontSize: 12, marginBottom: 4 }}>DKIM ({result.dkim.selector})</div>
              <div style={{ fontSize: 12, color: result.dkim.found ? 'var(--ok)' : 'var(--high)' }}>{result.dkim.verdict}</div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
