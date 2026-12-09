import { useCallback, useEffect, useMemo, useState } from 'react'
import { NavLink, Outlet, useOutletContext } from 'react-router-dom'
import StakeholderMatrixBanner from '../../components/StakeholderMatrixBanner.jsx'
import { api } from '../../api/client.js'
import { useFocus } from '../../hooks/useFocus.jsx'

const TABS = [
  { to: 'comments',      label: 'Comments' },
  { to: 'oob',           label: 'OOB' },
  { to: 'stakeholders',  label: 'Stakeholders' },
  { to: 'notifications', label: 'Notifications' },
]

export default function Comms() {
  const ctx = useOutletContext()
  // I2: the Notifications tab bumps this after a write so the banner (its summary) re-reads.
  const [notifyRev, setNotifyRev] = useState(0)
  const bumpNotify = useCallback(() => setNotifyRev(r => r + 1), [])
  const outCtx = useMemo(() => ({ ...ctx, bumpNotify }), [ctx, bumpNotify])
  // Focus (FM4): the banner shows only while a required notification is overdue or due within 12 h
  // (snapshot attention.notifications_due_12h, re-read when the banner would). Unknown → shown.
  const { focus } = useFocus()
  const incId = ctx?.inc?.id
  const [due12h, setDue12h] = useState(null)
  useEffect(() => {
    if (!focus || !incId) return undefined
    let alive = true
    api.getIncidentSnapshot(incId)
      .then(s => { if (alive) setDue12h(s?.attention?.notifications_due_12h ?? 1) })
      .catch(() => { if (alive) setDue12h(1) })
    return () => { alive = false }
  }, [focus, incId, notifyRev, ctx?.inc?.updated_at])
  return (
    <>
      {(!focus || due12h > 0) && (
        <StakeholderMatrixBanner incidentId={ctx?.inc?.id} rev={`${notifyRev}-${ctx?.inc?.updated_at}`} />
      )}
      <nav className="tabs-h" aria-label="Comms sections">
        {TABS.map(t => (
          <NavLink
            key={t.to}
            to={t.to}
            className={({ isActive }) => `tab-h ${isActive ? 'active' : ''}`}
          >
            {t.label}
          </NavLink>
        ))}
      </nav>
      <Outlet context={outCtx} />
    </>
  )
}
