import { memo, useEffect, useRef, useState } from 'react'
import { NavLink, useLocation } from 'react-router-dom'
import { api } from '../api/client.js'
import { PHASE } from '../lib/incidentVocab.js'
import { useFocus } from '../hooks/useFocus.jsx'
import { railItemInFocus } from '../lib/focus.js'

const PHASE_BY_VALUE = Object.fromEntries(PHASE.map(p => [p.value, p]))

// The incident's left rail. `groups` come from IncidentDetail (NAV_GROUPS):
// a group with a `phase` shows that phase's glyph and --phase-* colour on its
// label; an item with `count(snapshot)` shows a .sub-count badge (null = none).
//
// Counts come from GET /incidents/{id}/snapshot, re-read when the route changes,
// when `rev` changes (a tab's write: bumpRail in the Outlet context) and when the
// window regains focus (no polling). They are state of this component only, so a
// refresh re-renders the rail, never the page in the Outlet.
//
// Focus mode (FM3): items outside the incident's phase, your roles here (`roleKeys`) and the snapshot's
// `attention` fold into "More" (lib/focus.js RAIL_FOCUS). The page you're on always stays visible.
function IncidentRail({ incidentId, groups, rev, phase, roleKeys }) {
  const { pathname } = useLocation()
  const [snap, setSnap] = useState(null)
  const navRef = useRef(null)
  const { focus } = useFocus()
  const [moreOpen, setMoreOpen] = useState(false)

  useEffect(() => {
    let cancelled = false
    let seq = 0                       // only the newest response wins
    const load = () => {
      const n = ++seq
      api.getIncidentSnapshot(incidentId)
        .then(s => { if (!cancelled && n === seq) setSnap(s) })
        .catch(() => {})              // keep the last counts; the page reports its own errors
    }
    load()
    window.addEventListener('focus', load)
    return () => { cancelled = true; window.removeEventListener('focus', load) }
  }, [incidentId, pathname, rev])

  // Narrow screens: the rail is one scrolling row; bring the active item into view.
  useEffect(() => {
    const nav = navRef.current
    const a = nav?.querySelector('.sub-item.active')
    if (!a || nav.scrollWidth <= nav.clientWidth) return
    const n = nav.getBoundingClientRect(), r = a.getBoundingClientRect()
    if (r.left < n.left || r.right > n.right) nav.scrollLeft += r.left - n.left - (n.width - r.width) / 2
  }, [pathname])

  const here = pathname.split('/')[3]                   // /incidents/:id/<section>/…
  const ctx = { phase, roleKeys, attention: snap?.attention }
  const keep = (item) => !focus || item.to === here || railItemInFocus(item.to, ctx)
  const shown = groups.map(g => ({ ...g, items: g.items.filter(keep) })).filter(g => g.items.length)
  const folded = focus ? groups.map(g => ({ ...g, items: g.items.filter(i => !keep(i)) })).filter(g => g.items.length) : []
  const foldedCount = folded.reduce((n, g) => n + g.items.length, 0)

  const renderGroup = (group, gi, keyPrefix = '') => {
        const groupPhase = PHASE_BY_VALUE[group.phase]
        return (
          <div
            key={keyPrefix + (group.label || `g${gi}`)}
            className="sub-group"
            role={group.label ? 'group' : undefined}
            aria-label={group.label || undefined}
          >
            {group.label && (
              <div
                className="sub-group-label"
                aria-hidden="true"
                data-phase={group.phase}
                style={groupPhase ? { color: groupPhase.color } : undefined}
              >
                {groupPhase && <span className="phase-glyph" aria-hidden="true">{groupPhase.glyph}</span>}
                {group.label}
              </div>
            )}
            {group.items.map(item => {
              const badge = snap && item.count ? item.count(snap) : null
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  className={({ isActive }) => `sub-item ${isActive ? 'active' : ''}`}
                >
                  {item.label}
                  {badge && <span className="sub-count" title={badge.title}>{badge.text}</span>}
                </NavLink>
              )
            })}
          </div>
        )
  }

  return (
    <nav className="sub-nav" aria-label="Incident sections" ref={navRef}>
      {shown.map((g, gi) => renderGroup(g, gi))}
      {foldedCount > 0 && (
        <div className="sub-group" data-rail-more>
          <button type="button" className="sub-item sub-more" aria-expanded={moreOpen} onClick={() => setMoreOpen(o => !o)}
                  title="Focus mode folded these sections: outside this phase and your roles, and nothing needs attention">
            <span aria-hidden="true">{moreOpen ? '▾' : '▸'}</span> More ({foldedCount})
          </button>
        </div>
      )}
      {moreOpen && folded.map((g, gi) => renderGroup(g, gi, 'more-'))}
    </nav>
  )
}

export default memo(IncidentRail)
