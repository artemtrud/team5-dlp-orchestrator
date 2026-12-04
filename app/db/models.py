import uuid
import enum

from datetime import datetime
from decimal import Decimal

from sqlalchemy import (
    String, Boolean, DateTime, ForeignKey, Text,
    BigInteger, Numeric, text
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.dialects.postgresql import UUID, INET, JSONB, BYTEA, ENUM as PGEnum

from app.db.database import Base


class UserRole(str, enum.Enum):
    analyst = "analyst"
    admin = "admin"
    auditor = "auditor"


class IncidentStatus(str, enum.Enum):
    open = "open"
    triaged = "triaged"
    closed = "closed"
    false_positive = "false_positive"


class IncidentSeverity(str, enum.Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class EntityType(str, enum.Enum):
    ip = "ip"
    domain = "domain"
    url = "url"
    hash = "hash"
    user = "user"
    host = "host"


class VerdictSource(str, enum.Enum):
    analyst = "analyst"
    rule = "rule"
    ml = "ml"
    external = "external"


class VerdictLabel(str, enum.Enum):
    malicious = "malicious"
    suspicious = "suspicious"
    benign = "benign"
    unknown = "unknown"


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username: Mapped[str] = mapped_column(String(50), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[UserRole] = mapped_column(PGEnum(UserRole, name="userrole", create_type=False), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[IncidentStatus] = mapped_column(PGEnum(IncidentStatus, name="incident_status", create_type=False), nullable=False)
    severity: Mapped[IncidentSeverity] = mapped_column(PGEnum(IncidentSeverity, name="incident_severity", create_type=False), nullable=False)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    primary_ip: Mapped[str | None] = mapped_column(INET)
    primary_domain: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    entities = relationship("Entity", back_populates="incident")
    verdicts = relationship("Verdict", back_populates="incident", order_by="Verdict.created_at")


class Entity(Base):
    __tablename__ = "entities"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    type: Mapped[EntityType] = mapped_column(PGEnum(EntityType, name="entity_type", create_type=False), nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    value_hash: Mapped[bytes] = mapped_column(BYTEA, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    attrs: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))

    incident = relationship("Incident", back_populates="entities")


class Verdict(Base):
    __tablename__ = "verdicts"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    entity_id: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("entities.id", ondelete="CASCADE"))
    source: Mapped[VerdictSource] = mapped_column(PGEnum(VerdictSource, name="verdict_source", create_type=False), nullable=False)
    label: Mapped[VerdictLabel] = mapped_column(PGEnum(VerdictLabel, name="verdict_label", create_type=False), nullable=False)
    confidence: Mapped[Decimal | None] = mapped_column(Numeric(4, 3))
    reason: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    incident = relationship("Incident", back_populates="verdicts")


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    actor_role: Mapped[str | None] = mapped_column(Text)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    object_type: Mapped[str] = mapped_column(Text, nullable=False)
    object_id: Mapped[str] = mapped_column(Text, nullable=False)
    before: Mapped[dict | None] = mapped_column(JSONB)
    after: Mapped[dict | None] = mapped_column(JSONB)
    request_id: Mapped[str | None] = mapped_column(Text)
    ip: Mapped[str | None] = mapped_column(INET)