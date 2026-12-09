import { useCallback, useEffect, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { api } from '../../api/client.js'
import { useAuth } from '../../hooks/useAuth.jsx'
import { formatLocal } from '../../lib/datetime.js'
import FocusFold from '../../components/FocusFold.jsx'
import { useFocus, useFold } from '../../hooks/useFocus.jsx'

// The Incident Commander / Deputy role keys (backend incidents/access.py LEAD_ROLE_KEYS).
// Who may assign or remove them is the API's `assign_lead_roles` capability, not a rule here.
const LEAD_ROLE_KEYS = ['incident_commander', 'deputy_commander']

// L3 (R48): the picker shows on-call, availability and skills (GET /api/roster, /api/on-call/current).
const AVAILABILITY_LABEL = { available: 'Available', on_call: 'On-call', unavailable: 'Unavailable',
                             out_of_office: 'Out of office' }

function pickerLabel(u, profile, onCallId) {
  const bits = [u.username]
  if (u.id === onCallId) bits.push('ON CALL')
  if (profile?.availability) bits.push(AVAILABILITY_LABEL[profile.availability] || profile.availability)
  const skills = profile?.skills ?? []
  if (skills.length) bits.push(skills.slice(0, 3).join(', ') + (skills.length > 3 ? ` +${skills.length - 3}` : ''))
  return bits.join(' · ')
}

// ─── Role Coverage section ────────────────────────────────────────────────────

function RoleCoverage({ incidentId, refreshKey }) {
  const [slots, setSlots]   = useState(null)
  const [error, setError]   = useState(null)
  // Focus (FM4): only vacant roles show; the filled ones fold behind one line.
  const f = useFold()

  useEffect(() => {
    api.getRosterCoverage(incidentId)
      .then(d => setSlots(d.slots ?? []))
      .catch(e => setError(e.message ?? 'Could not load coverage'))
  }, [incidentId, refreshKey])

  if (error) return null  // non-critical — hide silently on error

  const filled  = slots?.filter(s => s.assignments.length > 0) ?? []
  const vacant  = slots?.filter(s => s.assignments.length === 0) ?? []

  return (
    <div style={{ marginTop: 'var(--space-6)' }}>
      <div style={{ marginBottom: 'var(--space-3)' }}>
        <h3 className="panel-h" style={{ margin: 0 }}>Role Coverage</h3>
        <div className="page-sub">
          CISA operational roles — filled vs. vacant on this incident.
        </div>
      </div>

      {slots === null && (
        <div style={{ fontSize: 12, color: 'var(--dim)' }}>Loading…</div>
      )}

      {slots !== null && f.fold && slots.length > 0 && vacant.length === 0 && (
        <div data-coverage-all-filled style={{ fontSize: 12, color: 'var(--dim)' }}>All roles filled.</div>
      )}

      {slots !== null && !(f.fold && vacant.length === 0) && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))', gap: 'var(--space-2)' }}>
          {(f.fold ? vacant : slots).map(slot => {
            const isFilled = slot.assignments.length > 0
            return (
              <div key={slot.role_id} style={{
                padding: 'var(--space-2) var(--space-3)',
                borderRadius: 'var(--radius)',
                border: '1px solid var(--border)',
                borderLeft: `3px solid ${isFilled ? 'var(--ok)' : 'var(--border)'}`,
                background: 'var(--surface)',
                opacity: isFilled ? 1 : 0.6,
              }}>
                <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--text)', marginBottom: 2 }}>
                  {slot.role_label}
                </div>
                {isFilled ? (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 3 }}>
                    {slot.assignments.map(a => (
                      <span key={a.assignment_id} style={{
                        fontSize: 11, padding: '1px 6px',
                        background: 'var(--accent-soft)', color: 'var(--accent)',
                        borderRadius: 'var(--radius-sm)', fontWeight: 600,
                      }}>{a.username}</span>
                    ))}
                  </div>
                ) : (
                  <div style={{ fontSize: 11, color: 'var(--dim)' }}>Vacant</div>
                )}
              </div>
            )
          })}
        </div>
      )}

      {slots !== null && slots.length > 0 && (
        <div style={{ marginTop: 'var(--space-2)', fontSize: 11, color: 'var(--dim)' }}>
          {filled.length} of {slots.length} roles filled
          {vacant.length > 0 && ` · ${vacant.length} vacant`}
        </div>
      )}
      <FocusFold {...f} count={filled.length} label="filled roles" />
    </div>
  )
}

// ─── Assign modal ─────────────────────────────────────────────────────────────

function AssignModal({ incidentId, canAssignLead, onClose, onCreated }) {
  const [users, setUsers]   = useState([])
  const [profiles, setProfiles] = useState({})        // user_id → roster entry (skills, availability)
  const [onCallId, setOnCallId] = useState(null)      // today's on-call responder
  const [roles, setRoles]   = useState([])
  const [userId, setUserId] = useState('')
  const [roleId, setRoleId] = useState('')
  const [notes, setNotes]   = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError]   = useState(null)

  useEffect(() => {
    Promise.all([
      api.listAssignableUsers(),
      api.listOperationalRoles(),
    ]).then(([u, r]) => {
      setUsers(u)
      // IC / Deputy are offered only with the assign_lead_roles capability (GET …/access).
      const active = (r.items ?? r).filter(x => x.is_active && (canAssignLead || !LEAD_ROLE_KEYS.includes(x.key)))
      setRoles(active)
      setRoleId(active.length ? active[0].id : '')
    }).catch(() => {})
    // Extra context only: the picker still works if the roster or rota can't be read.
    api.listRoster().then(r => setProfiles(Object.fromEntries((r.items ?? []).map(e => [e.user_id, e])))).catch(() => {})
    api.getCurrentOnCall().then(c => setOnCallId(c?.user_id ?? null)).catch(() => {})
  }, [canAssignLead])

  const handleSubmit = useCallback(async e => {
    e.preventDefault()
    if (!userId || !roleId) return
    setSaving(true)
    setError(null)
    try {
      const created = await api.createAssignment(incidentId, {
        user_id: userId,
        role_id: roleId,
        notes: notes.trim() || null,
      })
      onCreated(created)
    } catch (err) {
      setError(err.message ?? 'Failed to assign')
    } finally {
      setSaving(false)
    }
  }, [incidentId, userId, roleId, notes, onCreated])

  return (
    <div className="modal-backdrop">
      <div className="modal" style={{ maxWidth: 480 }}>
        <div className="modal-head">
          <h2>Assign to incident</h2>
          <button type="button" className="modal-close" onClick={onClose} aria-label="Close">×</button>
        </div>
        <form onSubmit={handleSubmit}>
          <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
            {error && <div className="alert error" role="alert"><span className="alert-icon">!</span><span>{error}</span></div>}

            <label className="field-label">
              User
              <select
                className="input"
                value={userId}
                onChange={e => setUserId(e.target.value)}
                required
              >
                <option value="">— select user —</option>
                {users.map(u => (
                  <option key={u.id} value={u.id}>{pickerLabel(u, profiles[u.id], onCallId)}</option>
                ))}
              </select>
              {userId && (profiles[userId]?.skills ?? []).length > 3 && (
                <span className="field-hint">Skills: {profiles[userId].skills.join(', ')}</span>
              )}
            </label>

            <label className="field-label">
              Operational role
              <select
                className="input"
                value={roleId}
                onChange={e => setRoleId(e.target.value)}
                required
              >
                {roles.map(r => (
                  <option key={r.id} value={r.id}>{r.label}</option>
                ))}
              </select>
            </label>

            <label className="field-label">
              Notes <span className="muted">(optional)</span>
              <textarea
                className="input"
                rows={2}
                value={notes}
                onChange={e => setNotes(e.target.value)}
                maxLength={1024}
              />
            </label>
          </div>

          <div className="modal-foot">
            <button type="button" className="btn ghost" onClick={onClose}>Cancel</button>
            <button type="submit" className="btn primary" disabled={saving || !userId || !roleId}>
              {saving ? 'Assigning…' : 'Assign'}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

// ─── Avatar initials ──────────────────────────────────────────────────────────

function Avatar({ username }) {
  const initials = username
    .split(/[\s._-]+/)
    .slice(0, 2)
    .map(w => w[0]?.toUpperCase() ?? '')
    .join('')
  return (
    <div style={{
      width: 36, height: 36, borderRadius: '50%',
      background: 'var(--accent-soft)',
      color: 'var(--accent)',
      display: 'flex', alignItems: 'center', justifyContent: 'center',
      fontFamily: 'var(--font-mono)',
      fontSize: 12, fontWeight: 700,
      flexShrink: 0,
    }}>
      {initials || '?'}
    </div>
  )
}

// ─── Assignment card ──────────────────────────────────────────────────────────

function AssignmentCard({ assignment, isLeadRole, currentUser, capabilities, isClosed, onRemoved }) {
  const [removing, setRemoving] = useState(false)
  const { focus } = useFocus()   // Focus (FM5): the card keeps name and role; the "Assigned … by …" line goes

  // Rights come from GET …/access: an IC / Deputy assignment needs assign_lead_roles (the
  // lead, or the creator / today's on-call while the incident has no lead, so a dead slot
  // can be cleared); any other, the lead (admins included) removes anyone's and analysts
  // their own. The API enforces the full rule.
  const canRemove = !isClosed && (isLeadRole
    ? capabilities.includes('assign_lead_roles')
    : capabilities.includes('remove_any_assignment') ||
      (capabilities.includes('remove_own_assignment') && assignment.user_id === currentUser?.id))

  const handleRemove = useCallback(async () => {
    if (!window.confirm(`Remove ${assignment.username} (${assignment.role_label})?`)) return
    setRemoving(true)
    try {
      await api.deleteAssignment(assignment.incident_id, assignment.id)
      onRemoved(assignment.id)
    } catch (err) {
      alert(err.message ?? 'Failed to remove')
      setRemoving(false)
    }
  }, [assignment, onRemoved])

  return (
    <div style={{
      background: 'var(--surface-2)',
      border: '1px solid var(--border)',
      borderRadius: 'var(--radius)',
      padding: 'var(--space-3)',
      display: 'flex', gap: 'var(--space-3)', alignItems: 'flex-start',
    }}>
      <Avatar username={assignment.username} />
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontWeight: 600, color: 'var(--text)', marginBottom: 2 }}>
          {assignment.username}
        </div>
        <div style={{
          display: 'inline-block',
          background: 'var(--accent-soft)',
          color: 'var(--accent)',
          borderRadius: 'var(--radius-sm)',
          padding: '1px 8px',
          fontSize: 12,
          fontWeight: 600,
          marginBottom: 4,
        }}>
          {assignment.role_label}
        </div>
        {assignment.notes && (
          <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 2 }}>
            {assignment.notes}
          </div>
        )}
        {!focus && (
        <div style={{ fontSize: 11, color: 'var(--dim)', marginTop: 4 }}>
          Assigned {formatLocal(assignment.assigned_at)}
          {assignment.assigned_by_username && ` by ${assignment.assigned_by_username}`}
        </div>
        )}
      </div>
      {canRemove && (
        <button
          className="btn ghost"
          style={{ flexShrink: 0 }}
          onClick={handleRemove}
          disabled={removing}
        >
          {removing ? '…' : 'Remove'}
        </button>
      )}
    </div>
  )
}

// ─── Main page ────────────────────────────────────────────────────────────────

export default function Assignments() {
  const { inc: incident, access, refreshAccess, bumpRail } = useOutletContext()
  const { user } = useAuth()
  const capabilities = access?.capabilities ?? []
  const [assignments, setAssignments]   = useState([])
  const [loading, setLoading]           = useState(true)
  const [showModal, setShowModal]       = useState(false)
  const [coverageKey, setCoverageKey]   = useState(0)
  const [leadRoleIds, setLeadRoleIds]   = useState(() => new Set())
  const isClosed = incident?.status === 'closed'

  // Which role ids are IC / Deputy (inactive roles too: an old assignment may hold one).
  useEffect(() => {
    let cancelled = false
    api.listOperationalRoles({ includeInactive: true })
      .then(r => { if (!cancelled) setLeadRoleIds(new Set((r.items ?? r).filter(x => LEAD_ROLE_KEYS.includes(x.key)).map(x => x.id))) })
      .catch(() => {})
    return () => { cancelled = true }
  }, [])

  const load = useCallback(async () => {
    if (!incident?.id) return
    try {
      const data = await api.listAssignments(incident.id)
      setAssignments(data.items ?? [])
    } catch (_) {}
    setLoading(false)
  }, [incident?.id])

  useEffect(() => { load() }, [load])

  // An IC / Deputy assignment added or removed can change my rights: re-read them.
  const handleCreated = useCallback(created => {
    setAssignments(prev => [...prev, created])
    setShowModal(false)
    setCoverageKey(k => k + 1)
    refreshAccess?.()
    bumpRail?.()
  }, [refreshAccess, bumpRail])

  const handleRemoved = useCallback(id => {
    setAssignments(prev => prev.filter(a => a.id !== id))
    setCoverageKey(k => k + 1)
    refreshAccess?.()
    bumpRail?.()
  }, [refreshAccess, bumpRail])

  return (
    <section className="panel">
      <div className="panel-toolbar">
        <div>
          <h2 className="panel-h">Assignments</h2>
          <div className="page-sub">
            IR team members and their operational roles on this incident.
          </div>
        </div>
        {!isClosed && user?.role !== 'viewer' && (
          <button className="btn primary"
            onClick={() => setShowModal(true)}>
            + Assign
          </button>
        )}
      </div>

      {loading && <p className="muted">Loading…</p>}

      {!loading && assignments.length === 0 && (
        <div className="panel-empty">
          No assignments yet.{!isClosed && ' Use "+ Assign" to add team members.'}
        </div>
      )}

      {!loading && assignments.length > 0 && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(280px, 1fr))', gap: 'var(--space-3)' }}>
          {assignments.map(a => (
            <AssignmentCard
              key={a.id}
              assignment={a}
              isLeadRole={leadRoleIds.has(a.role_id)}
              currentUser={user}
              capabilities={capabilities}
              isClosed={isClosed}
              onRemoved={handleRemoved}
            />
          ))}
        </div>
      )}

      <RoleCoverage incidentId={incident.id} refreshKey={coverageKey} />

      {showModal && (
        <AssignModal
          incidentId={incident.id}
          canAssignLead={capabilities.includes('assign_lead_roles')}
          onClose={() => setShowModal(false)}
          onCreated={handleCreated}
        />
      )}
    </section>
  )
}
