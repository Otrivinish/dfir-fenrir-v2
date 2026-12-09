import { useCallback, useEffect, useRef, useState } from 'react'
import { useNavigate, useOutletContext } from 'react-router-dom'
import { api } from '../../api/client.js'
import { useAuth } from '../../hooks/useAuth.jsx'
import { rowContainment } from './respond/actionTemplates.js'
import { formatLocal } from '../../lib/datetime.js'
import EntityDetailDrawer from './entities/EntityDetailDrawer.jsx'
import EntityLinkPrompt from '../../components/EntityLinkPrompt.jsx'
import EntityGraph from './entities/EntityGraph.jsx'
import ConnectModal from './entities/ConnectModal.jsx'
import BulkImportModal from './entities/BulkImportModal.jsx'
import ContainmentBadge from '../../components/ContainmentBadge.jsx'
import { useFocus } from '../../hooks/useFocus.jsx'

const ENTITY_TYPES = [
  { value: 'host',          label: 'Host'          },
  { value: 'user',          label: 'User'          },
  { value: 'ip',            label: 'IP'            },
  { value: 'domain',        label: 'Domain'        },
  { value: 'email',         label: 'Email'         },
  { value: 'service',       label: 'Service'       },
  { value: 'network_range', label: 'Network range' },
  { value: 'group',         label: 'Group'         },
  { value: 'other',         label: 'Other'         },
]

const CRITICALITY = [
  { value: 'low',      label: 'Low'      },
  { value: 'medium',   label: 'Medium'   },
  { value: 'high',     label: 'High'     },
  { value: 'critical', label: 'Critical' },
]

const TYPE_COLOR = {
  host:          '--entity-host',
  user:          '--entity-user',
  ip:            '--entity-ip',
  domain:        '--entity-domain',
  email:         '--entity-email',
  service:       '--entity-service',
  network_range: '--entity-network',
  group:         '--entity-group',
  other:         '--entity-other',
}

const labelOfType = (v) => ENTITY_TYPES.find(t => t.value === v)?.label || v
const typeColor   = (v) => `var(${TYPE_COLOR[v] || '--muted'})`
const critOf      = (v) => CRITICALITY.find(c => c.value === v) || CRITICALITY[1]

export default function Entities() {
  const { inc, bumpRail } = useOutletContext()
  const isClosed = inc?.status === 'closed'
  const { user } = useAuth()
  const navigate = useNavigate()
  // J5: Isolate / Disable / Block opens the Respond action form prefilled (not for viewers or closed incidents).
  const canContain = !isClosed && user?.role !== 'viewer'
  // L2 (R43): a viewer gets no write controls (the API refuses them); ro = closed or viewer.
  const viewer = user?.role === 'viewer'
  const ro = isClosed || viewer
  // Focus (FM5): the table view drops the Added column; the graph view and the drawer are unchanged.
  const { focus } = useFocus()

  const [items, setItems]           = useState([])
  const [relations, setRelations]   = useState([])
  const [loading, setLoading]       = useState(true)
  const [error, setError]           = useState(null)
  const [typeFilter, setTypeFilter] = useState('')
  const [critFilter, setCritFilter] = useState('')
  const [compOnly, setCompOnly]     = useState(false)    // K4: server-side ?compromised=true
  const [view, setView]             = useState('table')   // 'table' | 'graph'

  // Entity add/edit modal
  const [modal, setModal]           = useState(null)       // null | { mode, entity? }
  // TE: the entity just added — offer to link the timeline events that name it.
  const [justAdded, setJustAdded]   = useState(null)

  // Detail drawer
  const [selectedEntity, setSelectedEntity] = useState(null)

  // Connect modal
  const [connectSource, setConnectSource] = useState(null) // entity to connect from

  // Bulk import modal
  const [showBulkImport, setShowBulkImport] = useState(false)

  const [busy, setBusy]                   = useState(false)
  const [editingNameId, setEditingNameId] = useState(null)
  const [nameDraft, setNameDraft]         = useState('')

  // Each load gets a sequence number; only the newest one may set state, so an
  // older multi-page load that finishes late can't overwrite a newer view.
  const loadSeq = useRef(0)
  // The running load's controller: a newer load, an incident change or unmount aborts it.
  const loadAbort = useRef(null)

  const load = useCallback(async () => {
    const seq = ++loadSeq.current
    loadAbort.current?.abort()
    const { signal } = (loadAbort.current = new AbortController())
    setError(null)
    try {
      const params = {}
      if (typeFilter) params.type        = typeFilter
      if (critFilter) params.criticality = critFilter
      if (compOnly)   params.compromised = true
      // Every page, so the table and the graph hold all of the incident's entities.
      const [ents, relRes] = await Promise.all([
        api.listAllPages(api.listEntities, inc.id, params, 200, { signal }),
        api.listEntityRelations(inc.id),
      ])
      if (seq !== loadSeq.current) return
      setItems(ents)
      setRelations(relRes.items)
      // Sync the detail drawer entity if one is open
      if (selectedEntity) {
        const fresh = ents.find(e => e.id === selectedEntity.id)
        setSelectedEntity(fresh ?? null)
      }
    } catch (e) {
      if (seq === loadSeq.current && !signal.aborted) setError(e.message || 'Could not load entities')
    } finally {
      if (seq === loadSeq.current) setLoading(false)
    }
  }, [inc.id, typeFilter, critFilter, compOnly]) // intentionally excludes selectedEntity to avoid loop

  useEffect(() => { load(); return () => loadAbort.current?.abort() }, [load])
  // After a write: re-read the list and the rail's counts.
  const reload = useCallback(() => { bumpRail?.(); return load() }, [bumpRail, load])

  const onDelete = async (ent) => {
    const label = `${labelOfType(ent.type)}: ${ent.value}`
    if (!window.confirm(`Delete entity?\n\n${label}`)) return
    if (!window.confirm(`Confirm permanent deletion of:\n\n${label}\n\nThis cannot be undone.`)) return
    setBusy(true)
    try {
      await api.deleteEntity(inc.id, ent.id)
      if (selectedEntity?.id === ent.id) setSelectedEntity(null)
      await reload()
    } catch (e) {
      setError(e.message || 'Could not delete entity')
    } finally {
      setBusy(false)
    }
  }

  const setCriticality = async (ent, value) => {
    if (value === ent.criticality) return
    setBusy(true)
    try {
      await api.updateEntity(inc.id, ent.id, { criticality: value })
      await reload()
    } catch (e) {
      setError(e.message || 'Could not update criticality')
    } finally {
      setBusy(false)
    }
  }

  const toggleCompromised = async (ent) => {
    setBusy(true)
    try {
      await api.updateEntity(inc.id, ent.id, { compromised: !ent.compromised })
      await reload()
    } catch (e) {
      setError(e.message || 'Could not update compromised status')
    } finally {
      setBusy(false)
    }
  }

  const startNameEdit  = (ent) => { setEditingNameId(ent.id); setNameDraft(ent.name || '') }
  const cancelNameEdit = ()    => { setEditingNameId(null); setNameDraft('') }
  const saveNameEdit   = async (ent) => {
    const next = nameDraft.trim()
    if (next === (ent.name || '')) { cancelNameEdit(); return }
    setBusy(true)
    try {
      await api.updateEntity(inc.id, ent.id, { name: next || null })
      await reload()
    } catch (e) {
      setError(e.message || 'Could not update name')
    } finally {
      setBusy(false)
      cancelNameEdit()
    }
  }

  // Drawer callbacks
  const onEntityUpdated = useCallback(async () => {
    await reload()
  }, [reload])

  const onEntityDeleted = useCallback(async () => {
    setSelectedEntity(null)
    await reload()
  }, [reload])

  const openConnectModal = useCallback((entity) => {
    setConnectSource(entity)
  }, [])

  return (
    <section className="panel">
      <div className="panel-toolbar" style={{ flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)', flexWrap: 'wrap' }}>
          <h2 className="panel-h">Scope</h2>

          {/* View toggle */}
          <div style={{
            display: 'inline-flex', border: '1px solid var(--border)',
            borderRadius: 'var(--radius)', overflow: 'hidden', flexShrink: 0,
          }}>
            <button
              type="button"
              className={`btn ${view === 'table' ? 'primary' : 'ghost'}`}
              style={{ borderRadius: 0, borderRight: '1px solid var(--border)' }}
              onClick={() => setView('table')}
            >
              ≡ Table
            </button>
            <button
              type="button"
              className={`btn ${view === 'graph' ? 'primary' : 'ghost'}`}
              style={{ borderRadius: 0 }}
              onClick={() => setView('graph')}
            >
              ◎ Graph
            </button>
          </div>

          {view === 'table' && (
            <>
              <select className="select" value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} aria-label="Filter by type">
                <option value="">All types</option>
                {ENTITY_TYPES.map(t => <option key={t.value} value={t.value}>{t.label}</option>)}
              </select>
              <select className="select" value={critFilter} onChange={(e) => setCritFilter(e.target.value)} aria-label="Filter by criticality">
                <option value="">All criticalities</option>
                {CRITICALITY.map(c => <option key={c.value} value={c.value}>{c.label}</option>)}
              </select>
              <label className="tl-key-toggle">
                <input type="checkbox" checked={compOnly} onChange={(e) => setCompOnly(e.target.checked)} data-testid="ent-compromised-only" />
                Compromised only
              </label>
            </>
          )}
        </div>

        <div style={{ display: 'flex', gap: 'var(--space-2)', alignItems: 'center' }}>
          {!ro && (
            <button
              type="button"
              className="btn ghost"
              onClick={() => setShowBulkImport(true)}
              title="Bulk import from CSV"
            >
              ↑ Import CSV
            </button>
          )}
          {!viewer && (
            <button
              type="button"
              className="btn primary"
              onClick={() => setModal({ mode: 'create' })}
              disabled={isClosed}
              title={isClosed ? 'Closed incidents are read-only' : 'Add entity'}
            >
              + Add entity
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="alert error" role="alert">
          <span className="alert-icon">!</span><span>{error}</span>
        </div>
      )}

      {justAdded && !ro && <EntityLinkPrompt key={justAdded.id} incidentId={inc.id} entity={justAdded} />}

      {loading ? (
        <div className="panel-empty"><div>Loading…</div></div>
      ) : view === 'graph' ? (
        <EntityGraph
          entities={items}
          relations={relations}
          selectedEntityId={selectedEntity?.id ?? null}
          onSelectEntity={(ent) => setSelectedEntity(ent)}
        />
      ) : items.length === 0 ? (
        <div className="panel-empty">
          <div className="panel-empty-mark" aria-hidden="true">◇</div>
          <div>{typeFilter || critFilter || compOnly ? 'No entities match the filters.' : 'No entities yet.'}</div>
          {!ro && <div style={{ color: 'var(--dim)', fontSize: 12 }}>Click "Add entity" to record a host, user, service, …</div>}
        </div>
      ) : (
        <div className="table-scroll">
          <table className="settings-table">
            <thead>
              <tr>
                <th style={{ width: 110 }}>Type</th>
                <th>Value</th>
                <th>Name</th>
                <th style={{ width: 130 }}>Criticality</th>
                <th style={{ width: 120 }}>Compromised</th>
                {!focus && <th style={{ width: 140 }}>Added</th>}
                <th className="actions">Actions</th>
              </tr>
            </thead>
            <tbody>
              {items.map(ent => {
                const isSelected = selectedEntity?.id === ent.id
                return (
                  <tr
                    key={ent.id}
                    onClick={() => setSelectedEntity(isSelected ? null : ent)}
                    style={{
                      cursor: 'pointer',
                      background: isSelected ? 'var(--accent-soft)' : undefined,
                    }}
                  >
                    <td>
                      <span style={{
                        display: 'inline-flex', alignItems: 'center', gap: 5,
                        fontFamily: 'var(--font-mono)', fontSize: 10, fontWeight: 700,
                        letterSpacing: '0.08em', textTransform: 'uppercase',
                        color: typeColor(ent.type),
                      }}>
                        <span style={{ width: 7, height: 7, borderRadius: '50%', background: typeColor(ent.type), flexShrink: 0 }} />
                        {labelOfType(ent.type)}
                      </span>
                    </td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: 12, wordBreak: 'break-all' }}>
                      {ent.value}
                    </td>
                    <td>
                      {editingNameId === ent.id ? (
                        <input
                          className="input"
                          autoFocus
                          value={nameDraft}
                          onChange={(e) => setNameDraft(e.target.value)}
                          onBlur={() => saveNameEdit(ent)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter')  { e.preventDefault(); saveNameEdit(ent) }
                            if (e.key === 'Escape') { e.preventDefault(); cancelNameEdit() }
                          }}
                          maxLength={256}
                          onClick={(e) => e.stopPropagation()}
                        />
                      ) : (
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <button
                            type="button"
                            className="btn ghost"
                            onClick={(e) => { e.stopPropagation(); if (!ro) startNameEdit(ent) }}
                            disabled={ro}
                            title={isClosed ? 'Closed incidents are read-only' : 'Click to edit display name'}
                            style={{ textAlign: 'left',
                              fontFamily: 'var(--font-body)', fontWeight: 400,
                              minHeight: 28, justifyContent: 'flex-start' }}
                          >
                            {ent.name || <span style={{ color: 'var(--dim)' }}>—</span>}
                          </button>
                          {ent.file_count > 0 && (
                            <span style={{
                              fontSize: 9, fontFamily: 'var(--font-mono)', fontWeight: 700,
                              letterSpacing: '0.06em', textTransform: 'uppercase',
                              padding: '1px 5px', borderRadius: 'var(--radius-sm)',
                              background: 'var(--accent-soft)', color: 'var(--accent)',
                              border: '1px solid color-mix(in srgb, var(--accent) 30%, transparent)',
                              whiteSpace: 'nowrap', flexShrink: 0,
                            }}>
                              {ent.file_count} {ent.file_count === 1 ? 'file' : 'files'}
                            </span>
                          )}
                        </div>
                      )}
                    </td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <select
                        className="select compact"
                        value={ent.criticality}
                        onChange={(e) => setCriticality(ent, e.target.value)}
                        disabled={ro || busy}
                        aria-label="Criticality"
                      >
                        {CRITICALITY.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
                      </select>
                    </td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 4 }}>
                        <button
                          type="button"
                          className={`compromised-toggle ${ent.compromised ? 'is-compromised' : 'not-compromised'}`}
                          style={{ padding: '2px 8px', fontSize: 10 }}
                          onClick={() => !ro && toggleCompromised(ent)}
                          disabled={ro || busy}
                          title={ent.compromised ? 'Clear compromised flag' : 'Mark as compromised'}
                        >
                          {ent.compromised ? '⚠ Compromised' : '○ Clean'}
                        </button>
                        <ContainmentBadge containment={ent.containment} />
                      </div>
                    </td>
                    {!focus && (
                      <td title={formatLocal(ent.added_at)} style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--muted)' }}>
                        {formatLocal(ent.added_at).slice(0, 16)}
                      </td>
                    )}
                    <td className="actions" onClick={(e) => e.stopPropagation()}>
                      <span className="row-actions">
                        {canContain && (() => {
                          const rc = rowContainment('entity', ent)
                          return rc && (
                            <button type="button" className="btn ghost" data-row-contain={rc.template}
                                    title={`New containment action (${rc.template}) linked to this entity`}
                                    onClick={() => navigate(rc.href)}>{rc.label}</button>
                          )
                        })()}
                        <button
                          type="button"
                          className="btn ghost"
                          onClick={() => setModal({ mode: 'edit', entity: ent })}
                          disabled={ro || busy}
                        >Edit</button>
                        <button
                          type="button"
                          className="btn ghost"
                          onClick={() => onDelete(ent)}
                          disabled={ro || busy}
                        >Delete</button>
                      </span>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Entity add/edit modal */}
      {modal && (
        <EntityModal
          mode={modal.mode}
          entity={modal.entity}
          incidentId={inc.id}
          allEntities={items}
          onClose={() => setModal(null)}
          onSaved={(added) => { setModal(null); setJustAdded(added || null); reload() }}
        />
      )}

      {/* Entity detail drawer */}
      {selectedEntity && (
        <EntityDetailDrawer
          entity={selectedEntity}
          relations={relations}
          allEntities={items}
          incidentId={inc.id}
          isClosed={ro}
          onClose={() => setSelectedEntity(null)}
          onEntityUpdated={onEntityUpdated}
          onEntityDeleted={onEntityDeleted}
          onAddConnection={openConnectModal}
        />
      )}

      {/* Connect / add relationship modal */}
      {connectSource && (
        <ConnectModal
          sourceEntity={connectSource}
          allEntities={items}
          incidentId={inc.id}
          onClose={() => setConnectSource(null)}
          onSaved={() => { setConnectSource(null); reload() }}
        />
      )}

      {/* Bulk import modal */}
      {showBulkImport && (
        <BulkImportModal
          incidentId={inc.id}
          onClose={() => setShowBulkImport(false)}
          onImported={() => { setShowBulkImport(false); reload() }}
        />
      )}
    </section>
  )
}

const STANDARD_REL_TYPES = [
  'communicates with', 'executed on', 'wrote to', 'read from',
  'connected to', 'authenticates as', 'spawned', 'downloaded',
  'uploaded to', 'lateral movement to', 'owns', 'member of',
  'impersonated', 'dropped', 'deleted',
]

function EntityModal({ mode, entity, incidentId, allEntities, onClose, onSaved }) {
  const isEdit  = mode === 'edit'
  const others  = (allEntities || []).filter(e => !isEdit || e.id !== entity?.id)

  const [type,        setType]        = useState(entity?.type        || 'host')
  const [value,       setValue]       = useState(entity?.value       || '')
  const [name,        setName]        = useState(entity?.name        || '')
  const [description, setDescription] = useState(entity?.description || '')
  const [criticality, setCriticality] = useState(entity?.criticality || 'medium')
  const [compromised, setCompromised] = useState(entity?.compromised ?? false)

  // Relationship (create mode only)
  const [addRel,      setAddRel]      = useState(false)
  const [relTarget,   setRelTarget]   = useState(others[0]?.id || '')
  const [relType,     setRelType]     = useState(STANDARD_REL_TYPES[0])
  const [relCustom,   setRelCustom]   = useState('')
  const [relIsCustom, setRelIsCustom] = useState(false)
  const [relReversed, setRelReversed] = useState(false)

  const [busy,  setBusy]  = useState(false)
  const [error, setError] = useState(null)

  useEffect(() => {
    const onKey = (e) => { if (e.key === 'Escape' && !busy) onClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [busy, onClose])

  const onSubmit = async (e) => {
    e.preventDefault()
    setError(null)
    if (!isEdit && !value.trim()) { setError('Value is required.'); return }
    setBusy(true)
    try {
      if (isEdit) {
        await api.updateEntity(incidentId, entity.id, {
          name:        name.trim()        || null,
          description: description.trim() || null,
          criticality,
          compromised,
        })
      } else {
        const created = await api.createEntity(incidentId, {
          type,
          value:       value.trim(),
          name:        name.trim()        || null,
          description: description.trim() || null,
          criticality,
          compromised,
        })
        if (addRel && relTarget) {
          const finalRelType = relIsCustom ? relCustom.trim() : relType
          if (finalRelType) {
            const fromId = relReversed ? relTarget  : created.id
            const toId   = relReversed ? created.id : relTarget
            await api.createEntityRelation(incidentId, {
              from_entity_id:    fromId,
              to_entity_id:      toId,
              relationship_type: finalRelType,
            })
          }
        }
        onSaved(created)
        return
      }
      onSaved()
    } catch (err) {
      setError(err.message || 'Could not save entity.')
    } finally {
      setBusy(false)
    }
  }

  const newEntityLabel = (name || value || 'new entity').trim() || 'new entity'
  const targetEntity   = others.find(e => e.id === relTarget)
  const targetLabel    = targetEntity ? (targetEntity.name || targetEntity.value) : '?'

  return (
    <div
      className="modal-backdrop"
     
    >
      <div className="modal" role="dialog" aria-labelledby="entity-modal-title" style={{ maxWidth: 540 }}>
        <div className="modal-head">
          <h2 id="entity-modal-title">{isEdit ? 'Edit entity' : 'Add entity'}</h2>
          <button type="button" className="modal-close" onClick={onClose} disabled={busy} aria-label="Close">×</button>
        </div>
        <form onSubmit={onSubmit}>
          <div className="modal-body">
            <div className="form">
              <div className="form-row">
                <div className="field">
                  <label className="field-label" htmlFor="ent-type">Type</label>
                  <select id="ent-type" className="select" value={type}
                          onChange={(e) => setType(e.target.value)} disabled={isEdit}>
                    {ENTITY_TYPES.map(t => <option key={t.value} value={t.value}>{t.label}</option>)}
                  </select>
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="ent-crit">Criticality</label>
                  <select id="ent-crit" className="select" value={criticality}
                          onChange={(e) => setCriticality(e.target.value)}>
                    {CRITICALITY.map(c => <option key={c.value} value={c.value}>{c.label}</option>)}
                  </select>
                </div>
              </div>

              <div className="field">
                <label className="field-label" htmlFor="ent-value">Value (identifier)</label>
                <input
                  id="ent-value" className="input"
                  value={value} onChange={(e) => setValue(e.target.value)}
                  autoFocus={!isEdit} required={!isEdit}
                  disabled={isEdit}
                  maxLength={2048}
                  placeholder="e.g. WIN-FS01, jdoe, 10.0.0.5, evil.example.com"
                  style={{ fontFamily: 'var(--font-mono)' }}
                />
                {isEdit && (
                  <div className="field-hint">Type and value can't be changed. Delete and re-create to alter them.</div>
                )}
              </div>

              <div className="field">
                <label className="field-label" htmlFor="ent-name">Display name (optional)</label>
                <input
                  id="ent-name" className="input"
                  value={name} onChange={(e) => setName(e.target.value)}
                  maxLength={256}
                  placeholder="e.g. Finance file server"
                />
              </div>

              <div className="field">
                <label className="field-label" htmlFor="ent-desc">Description (optional)</label>
                <textarea
                  id="ent-desc" className="input"
                  value={description} onChange={(e) => setDescription(e.target.value)}
                  rows={3} maxLength={4096}
                />
              </div>

              {/* Compromised toggle */}
              <div className="field">
                <button
                  type="button"
                  className={`compromised-toggle ${compromised ? 'is-compromised' : 'not-compromised'}`}
                  onClick={() => setCompromised(c => !c)}
                >
                  {compromised ? '⚠ Mark as compromised — ON' : '○ Mark as compromised — OFF'}
                </button>
              </div>

              {/* Relationship (create mode only, requires at least one other entity) */}
              {!isEdit && others.length > 0 && (
                <div className="field" style={{
                  borderTop: '1px solid var(--border)',
                  paddingTop: 'var(--space-3)',
                  marginTop: 'var(--space-1)',
                }}>
                  <label style={{
                    fontSize: 11, color: 'var(--muted)',
                    cursor: 'pointer',
                    display: 'flex', alignItems: 'center', gap: 8,
                    userSelect: 'none',
                  }}>
                    <input
                      type="checkbox"
                      checked={addRel}
                      onChange={e => setAddRel(e.target.checked)}
                      style={{ cursor: 'pointer' }}
                    />
                    <span className="field-label" style={{ margin: 0 }}>Connect to an existing entity</span>
                  </label>

                  {addRel && (
                    <div className="form" style={{ marginTop: 'var(--space-3)', gap: 'var(--space-3)' }}>
                      <div className="field">
                        <label className="field-label" htmlFor="rel-target">Other entity</label>
                        <select
                          id="rel-target"
                          className="select"
                          value={relTarget}
                          onChange={e => setRelTarget(e.target.value)}
                        >
                          {others.map(e => (
                            <option key={e.id} value={e.id}>
                              {e.type}: {e.name || e.value}
                            </option>
                          ))}
                        </select>
                      </div>

                      <div className="field">
                        <label className="field-label">Direction</label>
                        <div style={{ display: 'flex', gap: 'var(--space-2)' }}>
                          <button type="button"
                            className={`btn ${!relReversed ? 'primary' : 'ghost'}`}
                            onClick={() => setRelReversed(false)}
                          >
                            {newEntityLabel} →
                          </button>
                          <button type="button"
                            className={`btn ${relReversed ? 'primary' : 'ghost'}`}
                            onClick={() => setRelReversed(true)}
                          >
                            ← {newEntityLabel}
                          </button>
                        </div>
                      </div>

                      <div className="field">
                        <label className="field-label" htmlFor="rel-type">Relationship type</label>
                        {!relIsCustom ? (
                          <select id="rel-type" className="select" value={relType}
                                  onChange={e => setRelType(e.target.value)}>
                            {STANDARD_REL_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
                          </select>
                        ) : (
                          <input id="rel-type" className="input" autoFocus
                                 value={relCustom} onChange={e => setRelCustom(e.target.value)}
                                 maxLength={64} placeholder="e.g. pivot host for" />
                        )}
                        <label style={{ fontSize: 11, color: 'var(--muted)', cursor: 'pointer',
                                        display: 'flex', alignItems: 'center', gap: 6, marginTop: 6 }}>
                          <input type="checkbox" checked={relIsCustom}
                                 onChange={e => setRelIsCustom(e.target.checked)}
                                 style={{ cursor: 'pointer' }} />
                          Custom type
                        </label>
                      </div>

                      {/* Preview line */}
                      <div style={{
                        background: 'var(--surface-2)', border: '1px solid var(--border)',
                        borderRadius: 'var(--radius)', padding: '6px 10px',
                        fontFamily: 'var(--font-mono)', fontSize: 10, color: 'var(--muted)',
                      }}>
                        {relReversed
                          ? <><span style={{ color: 'var(--text)' }}>{targetLabel}</span>{' '}
                              <span style={{ color: 'var(--accent)' }}>[{relIsCustom ? (relCustom || '…') : relType}]</span>
                              {' → '}<span style={{ color: 'var(--text)' }}>{newEntityLabel}</span></>
                          : <><span style={{ color: 'var(--text)' }}>{newEntityLabel}</span>{' '}
                              <span style={{ color: 'var(--accent)' }}>[{relIsCustom ? (relCustom || '…') : relType}]</span>
                              {' → '}<span style={{ color: 'var(--text)' }}>{targetLabel}</span></>
                        }
                      </div>
                    </div>
                  )}
                </div>
              )}

              {error && (
                <div className="alert error" role="alert">
                  <span className="alert-icon">!</span><span>{error}</span>
                </div>
              )}
            </div>
          </div>
          <div className="modal-foot">
            <button type="button" className="btn ghost" onClick={onClose} disabled={busy}>Cancel</button>
            <button type="submit" className="btn primary" disabled={busy}>
              {busy ? 'Saving…' : (isEdit ? 'Save changes' : 'Add entity')}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}
