// Focus mode rules (slice FM, docs/focus-mode-slice.md): what focus mode folds, in one reviewable place.
//
// Safety floor -- never folded, on any page (FM rule 1): severity, TLP, the DARK OP pill and banner, the
// TLP:RED outbound banner, legal clock chips, NOT CONTAINED, anything overdue, a handoff waiting for you,
// exhibit verify failures and pending custody transfers, ⚠ TI and LOL badges, compromised marks, the OSINT
// OPSEC warning, closed / read-only notices, errors, the session guard, unsaved-work markers, readiness
// blockers. Data out (exports, reports, disclosure packages, the API, MCP) is never filtered (rule 2).

// Sidebar groups that stay with focus on; the others fold into "More" (the page you're on stays visible).
export const SIDEBAR_KEEP = new Set(['Operate'])

// Notification types that only reach the bell with focus on: frequent and low-urgency (the phase stepper
// already shows a phase change). Every other type still becomes a toast.
export const TOAST_MUTED = new Set(['warroom_message', 'comment', 'phase_changed'])

// Incident rail (FM3, D2): an item stays visible when ANY of its conditions holds -- the incident's 800-61 R3
// phase, a role you hold on the incident (GET …/access my_role_keys), or the item needs attention (snapshot
// `attention`, computed by the API). The rest fold into "More" in their usual order; the page you're on
// always stays visible. Role keys are the seeded ones (auth/bootstrap.py); a custom role gets the phase rule.
const PREP = 'preparation', DA = 'detection_and_analysis', CER = 'containment_eradication_recovery', POST = 'post_incident'
const LEADS = ['incident_commander', 'deputy_commander']
export const RAIL_FOCUS = {
  situation:              { always: true },
  details:                {},                                               // reached from "Edit details"
  assignments:            { phases: [PREP], roles: LEADS, attention: a => a.ic_vacant },
  playbook:               { phases: [PREP, DA, CER], attention: a => a.tasks_overdue_mine > 0 },
  handoffs:               { roles: LEADS, attention: a => a.handoffs_pending_for_me > 0 },
  comms:                  { roles: ['communications_lead', 'data_protection_officer'], attention: a => a.notifications_due_12h > 0 },
  legal:                  { roles: ['legal_liaison', 'data_protection_officer'], attention: a => a.legal_due_12h > 0 },
  evidence:               { phases: [DA], roles: ['lead_investigator'],
                            attention: a => a.exhibits_verify_failed > 0 || a.custody_transfers_for_me > 0 },
  forensic:               { phases: [DA], roles: ['lead_investigator'] },
  timeline:               { phases: [DA, CER, POST], roles: ['recorder'] },
  scope:                  { phases: [DA, CER] },
  iocs:                   { phases: [DA, CER] },
  mitre:                  { phases: [POST], roles: ['lead_investigator'] },
  notes:                  { phases: [DA, CER, POST], roles: ['recorder'] },
  containment:            { phases: [DA, CER], attention: a => a.containment_open_mine > 0 },   // containment can start in D&A
  'eradication-recovery': { phases: [CER] },
  recovery:               { phases: [CER] },
  decisions:              { phases: [CER], roles: LEADS },
  'post-incident':        { phases: [POST] },
  'audit-log':            {},
}

export function railItemInFocus(to, { phase, roleKeys, attention }) {
  const r = RAIL_FOCUS[to]
  if (!r) return true                                   // an item this table doesn't know is never hidden
  return !!(r.always
    || r.phases?.includes(phase)
    || r.roles?.some(k => roleKeys?.includes(k))
    || (attention && r.attention?.(attention)))
}
