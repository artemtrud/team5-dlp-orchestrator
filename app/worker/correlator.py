import asyncio
import json
import hashlib
import os
import uuid
from datetime import datetime, timezone, timedelta

import redis.asyncio as redis
from sqlalchemy import select

from app.db.database import AsyncSessionLocal
from app.db.models import (
    Incident, IncidentStatus, IncidentSeverity,
    Entity, EntityType)

REDIS_URL = os.getenv("REDIS_URL", "redis://event-bus:6379/0")
WINDOW_SECONDS = 300

def parse_timestamp(value):
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)
    return result


async def save_incident(incident_id, event):
    event_time = parse_timestamp(event["timestamp"])
    now = datetime.now(timezone.utc)

    async with AsyncSessionLocal() as session:
        async with session.begin():
            incident = await session.get(Incident, uuid.UUID(incident_id))

            if incident is None:
                incident = Incident(
                    id=uuid.UUID(incident_id),
                    title=f"Activity detected: {event['domain']}",
                    status=IncidentStatus.open,
                    severity=IncidentSeverity.medium,
                    window_start=event_time,
                    window_end=event_time + timedelta(seconds=1),
                    primary_ip=event["client_ip"],
                    primary_domain=event["domain"],
                    created_at=now,
                    updated_at=now,
                )
                session.add(incident)
            else:
                max_end = incident.window_start + timedelta(minutes=5)
                incident.window_end = max(
                    incident.window_end,
                    min(event_time, max_end)
                )
                incident.updated_at = now

            await save_entities(session, incident_id, event)

async def save_entities(session, incident_id, event):
    entities = event.get("entities", [])
    event_time = parse_timestamp(event["timestamp"])

    for item in entities:
        masked_value = item["masked_value"]

        if not any(marker in masked_value for marker in ("*", "#", "[MASKED]")):
            raise ValueError("Нельзя сохранить немаскированную сущность")

        entity_hash = hashlib.sha256(masked_value.encode()).digest()

        existing = await session.execute(
            select(Entity).where(
                Entity.incident_id == uuid.UUID(incident_id),
                Entity.type == EntityType.user,
                Entity.value_hash == entity_hash
            )
        )
        entity = existing.scalar_one_or_none()

        if entity:
            entity.last_seen = event_time
        else:
            session.add(Entity(
                incident_id=uuid.UUID(incident_id),
                type=EntityType.user,
                value=masked_value,
                value_hash=entity_hash,
                first_seen=event_time,
                last_seen=event_time,
                attrs={
                    "entity_type": item["entity_type"],
                    "confidence": item["confidence"]
                }
            ))

async def process_events():
    r = redis.from_url(REDIS_URL, decode_responses=True)
    last_id = "$"

    print("[Worker] Started", flush=True)

    try:
        while True:
            streams = await r.xread(
                {"dlp_events_stream": last_id},
                block=5000,
                count=10
            )

            for _, messages in streams:
                for msg_id, fields in messages:
                    last_id = msg_id
                    event = json.loads(fields["data"])

                    window_key = (
                        f"incident_window:{event['client_ip']}:{event['domain']}"
                    )

                    incident_id = await r.get(window_key)

                    if not incident_id:
                        incident_id = str(uuid.uuid4())
                        await r.setex(
                            window_key,
                            WINDOW_SECONDS,
                            incident_id
                        )
                        event_type = "INCIDENT_CREATED"
                    else:
                        event_type = "INCIDENT_UPDATED"

                    await save_incident(incident_id, event)

                    ws_message = {
                        "event": event_type,
                        "data": {
                            "id": incident_id,
                            "source_added": event["source"],
                            "client_ip": event["client_ip"],
                            "domain": event["domain"],
                            "timestamp": event["timestamp"],
                            "action": event.get("action", "WARN"),
                        }
                    }

                    await r.publish(
                        "ws_incidents_channel",
                        json.dumps(ws_message)
                    )

                    print(
                        f"[{event_type}] ID={incident_id} "
                        f"| {event['source']} -> "
                        f"{event['client_ip']} -> {event['domain']}",
                        flush=True
                    )
    finally:
        await r.aclose()


if __name__ == "__main__":
    asyncio.run(process_events())