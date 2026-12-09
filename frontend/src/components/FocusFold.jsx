import { useState } from 'react'
import { useFocus } from '../hooks/useFocus.jsx'

// "Focus: n … hidden · Show": the one line every focus fold uses (it generalises the Timeline's
// system-events banner), so folding is always visible and one click away (FM rule 3). Renders
// nothing with focus off or nothing folded. Pair with useFold(): <FocusFold {...f} count={n} label="…" />.
export default function FocusFold({ count, label, expanded, toggle }) {
  const { focus } = useFocus()
  if (!focus || !count) return null
  return (
    <div className="focus-fold" data-focus-fold>
      <span aria-hidden="true">◎ </span>
      {expanded ? `Focus: showing ${count} folded ${label}` : `Focus: ${count} ${label} hidden`}
      {' · '}
      <button type="button" className="btn-link" onClick={toggle} aria-expanded={!!expanded}>
        {expanded ? 'Fold' : 'Show'}
      </button>
    </div>
  )
}

// A help paragraph that shrinks to an ⓘ toggle in focus mode (the only fold without a count).
export function FocusHelp({ as: Tag = 'p', children, ...rest }) {
  const { focus } = useFocus()
  const [open, setOpen] = useState(false)
  if (!focus) return <Tag {...rest}>{children}</Tag>
  return (
    <>
      <button type="button" className="btn-link focus-help-i" aria-expanded={open} onClick={() => setOpen(o => !o)} data-focus-help>
        ⓘ {open ? 'Hide help' : 'Help'}
      </button>
      {open && <Tag {...rest}>{children}</Tag>}
    </>
  )
}
