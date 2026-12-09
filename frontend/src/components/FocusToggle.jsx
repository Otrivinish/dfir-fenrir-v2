import { useFocus } from '../hooks/useFocus.jsx'

// Topbar "◎ Focus" toggle (slice FM). Off by default; never switches itself on.
export default function FocusToggle() {
  const { focus, setFocus } = useFocus()
  return (
    <button
      type="button"
      className="focus-toggle"
      aria-pressed={focus}
      onClick={() => setFocus(!focus)}
      title={focus
        ? 'Focus mode is on: finished work and reference detail are folded. Click to show everything.'
        : 'Focus mode: show only the open work for your phase and role. Nothing is deleted; folds show a count.'}
    >
      <span aria-hidden="true">◎</span> {focus ? 'Focus on' : 'Focus'}
    </button>
  )
}
