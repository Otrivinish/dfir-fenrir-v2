import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'

// Focus mode (slice FM, docs/focus-mode-slice.md): one toggle, saved per browser (D1), that folds
// everything but the open work for the analyst's phase and role. Presentation only: it never changes
// data, permissions, exports or what the API returns. <html data-focus="on"> drives the CSS-only folds;
// the rules live in lib/focus.js.
const KEY = 'fenrir.focus'

const FocusCtx = createContext({ focus: false, setFocus: () => {} })

export function FocusProvider({ children }) {
  const [focus, setFocusState] = useState(() => {
    try { return localStorage.getItem(KEY) === '1' } catch { return false }
  })

  useEffect(() => {
    if (focus) document.documentElement.setAttribute('data-focus', 'on')
    else document.documentElement.removeAttribute('data-focus')
    try { localStorage.setItem(KEY, focus ? '1' : '0') } catch {}
  }, [focus])

  const setFocus = useCallback((on) => setFocusState(!!on), [])
  const value = useMemo(() => ({ focus, setFocus }), [focus, setFocus])
  return <FocusCtx.Provider value={value}>{children}</FocusCtx.Provider>
}

export function useFocus() {
  return useContext(FocusCtx)
}

// One fold on a page: `fold` is true while focus is on and the analyst hasn't pressed Show. Show lasts
// for this page view only (component state), so the next visit is folded again (FM rule 3).
export function useFold() {
  const { focus } = useFocus()
  const [expanded, setExpanded] = useState(false)
  const toggle = useCallback(() => setExpanded(e => !e), [])
  return { fold: focus && !expanded, focus, expanded, toggle }
}
