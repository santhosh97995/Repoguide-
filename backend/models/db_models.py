from datetime import datetime, timezone
from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship
from database import Base


def utcnow():
    return datetime.now(timezone.utc)


class Repository(Base):
    __tablename__ = "repositories"

    id = Column(Integer, primary_key=True, index=True)
    repository_name = Column(String(200), nullable=False)
    source_type = Column(String(40), nullable=False)  # github | local | zip | demo
    repository_url = Column(String(500), nullable=True)
    created_at = Column(DateTime, default=utcnow)

    scans = relationship("Scan", back_populates="repository", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    repository_id = Column(Integer, ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False)
    scan_status = Column(String(40), default="queued")  # queued | running | completed | failed | cancelled
    current_stage = Column(String(120), default="Initializing")
    progress_pct = Column(Integer, default=0)
    files_scanned = Column(Integer, default=0)
    total_findings = Column(Integer, default=0)
    security_score = Column(Integer, default=100)
    languages_json = Column(Text, default="{}")
    scan_notes = Column(Text, default="")
    started_at = Column(DateTime, default=utcnow)
    completed_at = Column(DateTime, nullable=True)
    scan_duration = Column(Float, default=0.0)

    repository = relationship("Repository", back_populates="scans")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")
    dependencies = relationship("Dependency", back_populates="scan", cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    rule_id = Column(String(60), nullable=False)
    file_path = Column(String(500), nullable=False)
    line_number = Column(Integer, default=1)
    category = Column(String(60), nullable=False)  # secret | code_analysis | configuration | git_history
    severity = Column(String(20), nullable=False)  # Critical | High | Medium | Low
    confidence = Column(String(20), default="High")
    description = Column(Text, nullable=False)
    masked_evidence = Column(Text, default="")
    recommendation = Column(Text, default="")  # JSON string with structured fix guidance
    fingerprint = Column(String(64), index=True, nullable=False)
    status = Column(String(30), default="open")  # open | false_positive | resolved
    commit_hash = Column(String(60), nullable=True)
    commit_date = Column(String(60), nullable=True)
    detected_at = Column(DateTime, default=utcnow)

    scan = relationship("Scan", back_populates="findings")


class Dependency(Base):
    __tablename__ = "dependencies"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    ecosystem = Column(String(30), default="python")  # python | javascript
    package_name = Column(String(150), nullable=False)
    detected_version = Column(String(60), default="unspecified")
    advisory_id = Column(String(80), default="UNAVAILABLE")
    severity = Column(String(30), default="Unknown")
    fixed_version = Column(String(60), default="")
    description = Column(Text, default="")
    advisory_url = Column(String(400), default="")
    status = Column(String(40), default="checked")  # vulnerable | clean | unavailable

    scan = relationship("Scan", back_populates="dependencies")


class AppSetting(Base):
    __tablename__ = "settings"

    id = Column(Integer, primary_key=True, index=True)
    setting_name = Column(String(100), unique=True, nullable=False)
    setting_value = Column(String(500), nullable=False)
