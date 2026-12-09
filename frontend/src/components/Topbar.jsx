import { useEffect, useRef } from 'react'
import { useLocation } from 'react-router-dom'
import { useAuth } from '../hooks/useAuth.jsx'
import ThemePicker from './ThemePicker.jsx'
import TimezonePicker from './TimezonePicker.jsx'
import NotificationBell from './NotificationBell.jsx'
import GlobalSearch from './GlobalSearch.jsx'
import FocusToggle from './FocusToggle.jsx'
import { NAV_GROUPS, FOOT_NAV, activeTarget } from './Sidebar.jsx'

// The crumb is the label of the sidebar link that is lit for this path (the same most-specific
// match), so the two never disagree. A path no link covers shows its first segment.
const CRUMB_LINKS = [...NAV_GROUPS.flatMap(g => g.items), ...FOOT_NAV]

function crumbFromPath(pathname) {
  const to = activeTarget(CRUMB_LINKS, pathname)
  if (to) return CRUMB_LINKS.find(l => l.to === to).label.toUpperCase()
  return (pathname.split('/').filter(Boolean)[0] || '').replace(/-/g, ' ').toUpperCase()
}

export default function Topbar() {
  const loc = useLocation()
  const { signOut } = useAuth()
  const here = crumbFromPath(loc.pathname)
  // R138 (L3): publish the bar's real height as --topbar-h. Below 700 px it wraps into rows, and the
  // fixed War Room drawer (warroom.css) must start under it, not at a fixed 52 px.
  const barRef = useRef(null)
  useEffect(() => {
    const el = barRef.current
    if (!el || typeof ResizeObserver === 'undefined') return
    const root = document.documentElement
    const publish = () => root.style.setProperty('--topbar-h', `${el.offsetHeight}px`)
    publish()
    const ro = new ResizeObserver(publish)
    ro.observe(el)
    return () => { ro.disconnect(); root.style.removeProperty('--topbar-h') }
  }, [])
  return (
    <header className="topbar" ref={barRef}>
      <span className="crumb">FENRIR // <b>{here}</b></span>

      {/* Bell sits left of the search bar — distinct from the top-right cluster */}
      <NotificationBell />

      <GlobalSearch />

      <div className="topbar-right">
        <FocusToggle />
        <TimezonePicker variant="inline" />
        <ThemePicker variant="inline" />
        <button className="icon-btn" type="button" onClick={signOut} title="Sign out" aria-label="Sign out">⏻</button>
      </div>
    </header>
  )
}
