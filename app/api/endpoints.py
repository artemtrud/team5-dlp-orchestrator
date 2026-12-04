from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.db.database import get_db
from app.db.models import (
    Incident,
    Verdict,
    IncidentStatus,
    VerdictLabel,
)
from app.core.permissions import view_incidents, change_incident


router = APIRouter(prefix="/api/v1", tags=["Frontend API"])


class IncidentStatusUpdate(BaseModel):
    status: IncidentStatus


def incident_to_dict(incident: Incident):
    return {
        "id": str(incident.id),
        "title": incident.title,
        "status": incident.status.value,
        "severity": incident.severity.value,
        "client_ip": str(incident.primary_ip) if incident.primary_ip else None,
        "domain": incident.primary_domain,
        "window_start": incident.window_start,
        "window_end": incident.window_end,
        "final_action": incident.verdicts[-1].label.value if incident.verdicts else None,
        "entities_summary": [
             entity.attrs.get("entity_type", entity.type.value)
             for entity in incident.entities
        ],
        "created_at": incident.created_at,
    }


@router.get("/incidents")
async def get_incidents(
    incident_status: IncidentStatus | None = Query(default=None, alias="status"),
    action: VerdictLabel | None = None,
    domain: str | None = None,
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(view_incidents),
):
    query = select(Incident).options(
        selectinload(Incident.entities),
        selectinload(Incident.verdicts),
    )

    if incident_status:
        query = query.where(Incident.status == incident_status)

    if domain:
        query = query.where(Incident.primary_domain.ilike(f"%{domain}%"))

    if action:
        query = query.where(Incident.verdicts.any(Verdict.label == action))

    query = query.order_by(Incident.created_at.desc())
    query = query.offset((page - 1) * size).limit(size)

    result = await db.execute(query)
    incidents = result.scalars().all()

    return {
        "page": page,
        "size": size,
        "items": [incident_to_dict(item) for item in incidents],
    }


@router.get("/incidents/{incident_id}")
async def get_incident(
    incident_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(view_incidents),
):
    query = (
        select(Incident)
        .options(
            selectinload(Incident.entities),
            selectinload(Incident.verdicts),
        )
        .where(Incident.id == incident_id)
    )

    result = await db.execute(query)
    incident = result.scalar_one_or_none()

    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    data = incident_to_dict(incident)

    entities_result = await db.execute(
        text("""
            SELECT type, value, first_seen, last_seen, attrs
            FROM v_entities_masked
            WHERE incident_id = :incident_id
        """),
        {"incident_id": incident_id},
    )

    data["entities"] = [
        {
            "type": item["type"],
            "entity_type": (item["attrs"] or {}).get("entity_type"),
            "value": item["value"],
            "confidence": (item["attrs"] or {}).get("confidence"),
            "first_seen": item["first_seen"],
            "last_seen": item["last_seen"],
        }
        for item in entities_result.mappings().all()
    ]

    data["verdicts"] = [
        {
            "source": verdict.source.value,
            "label": verdict.label.value,
            "confidence": verdict.confidence,
            "reason": verdict.reason,
        }
        for verdict in incident.verdicts
    ]

    return data


@router.patch("/incidents/{incident_id}/status")
async def update_incident_status(
    incident_id: UUID,
    body: IncidentStatusUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(change_incident),
):

    await db.execute(
    text("""
        SELECT
            set_config('app.user_id', :user_id, true),
            set_config('app.user_role', :user_role, true)
    """),
    {
        "user_id": str(current_user["id"]),
        "user_role": current_user["role"]
    }
    )
    result = await db.execute(
        select(Incident).where(Incident.id == incident_id)
    )
    incident = result.scalar_one_or_none()

    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    incident.status = body.status

    await db.commit()
    await db.refresh(incident)

    return {
        "id": str(incident.id),
        "status": incident.status.value,
        "message": "Incident status updated",
    }