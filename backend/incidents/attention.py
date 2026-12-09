"""What needs attention on one incident, for the caller (focus mode, FM; docs/focus-mode-slice.md).

Counts only. Focus mode's incident rail keeps an item visible whatever the phase while one of these is
non-zero, so the server decides what needs attention and the GUI and MCP read the same answer. The
12-hour band is the one the legal clock and notification chips colour amber / red (and the reminders use).
"""
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from models import (Evidence, Incident, IncidentAssignment, IncidentHandoff, OperationalRole, PlaybookTask,
                    RegulatoryDeadline, RespondAction, StakeholderNotification, User, utcnow)
from schemas import IncidentAttention

DUE_SOON = timedelta(hours=12)


async def rollup(db: AsyncSession, inc: Incident, user: User) -> IncidentAttention:
    now = utcnow()

    async def count(model, *where) -> int:
        return int((await db.execute(
            select(func.count()).select_from(model).where(model.incident_id == inc.id, *where))).scalar() or 0)

    ic_held = int((await db.execute(
        select(func.count()).select_from(IncidentAssignment)
        .join(OperationalRole, OperationalRole.id == IncidentAssignment.role_id)
        .join(User, User.id == IncidentAssignment.user_id)
        .where(IncidentAssignment.incident_id == inc.id, OperationalRole.key == "incident_commander",
               User.is_active == True)  # noqa: E712
    )).scalar() or 0)
    return IncidentAttention(
        legal_due_12h=await count(RegulatoryDeadline, RegulatoryDeadline.status.in_(("pending", "in_progress")),
                                  RegulatoryDeadline.deadline_at <= now + DUE_SOON),
        notifications_due_12h=await count(StakeholderNotification, StakeholderNotification.required == True,  # noqa: E712
                                          StakeholderNotification.status == "pending",
                                          StakeholderNotification.superseded_at.is_(None),
                                          StakeholderNotification.due_at <= now + DUE_SOON),
        handoffs_pending_for_me=await count(IncidentHandoff, IncidentHandoff.status == "pending",
                                            IncidentHandoff.incoming_user_id == user.id),
        tasks_overdue_mine=await count(PlaybookTask, PlaybookTask.archived_at.is_(None),
                                       PlaybookTask.assignee_id == user.id,
                                       PlaybookTask.status.in_(("open", "in_progress")), PlaybookTask.due_at < now),
        containment_open_mine=await count(RespondAction, RespondAction.category == "containment",
                                          RespondAction.assignee_id == user.id,
                                          RespondAction.status.in_(("open", "in_progress"))),
        exhibits_verify_failed=await count(Evidence, Evidence.status == "verify_failed"),
        custody_transfers_for_me=await count(Evidence, Evidence.pending_custodian_id == user.id),
        ic_vacant=ic_held == 0,
    )
