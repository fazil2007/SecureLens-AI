from sqlalchemy import Column, DateTime, Integer, String, Text, func, ForeignKey, UniqueConstraint
from .database import Base

class Scan(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String(255), nullable=False)
    risk_score = Column(Integer, nullable=False)
    findings_count = Column(Integer, nullable=False)
    critical_count = Column(Integer, nullable=False)
    high_count = Column(Integer, nullable=False)
    results_json = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class FindingExplanation(Base):
    __tablename__ = "finding_explanations"
    __table_args__ = (UniqueConstraint("scan_id", "finding_index", name="uq_scan_finding_explanation"),)

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_index = Column(Integer, nullable=False)
    model = Column(String(120), nullable=False)
    explanation = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class FindingTriage(Base):
    __tablename__ = "finding_triage"
    __table_args__ = (UniqueConstraint("scan_id", "finding_index", name="uq_scan_finding_triage"),)

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_index = Column(Integer, nullable=False)
    status = Column(String(24), nullable=False, default="open")
    note = Column(Text, nullable=False, default="")
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
