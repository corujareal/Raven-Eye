from __future__ import annotations
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from ..crawler.filters import Scope
from .events import Event, EventBus

@dataclass(slots=True)
class ScanRun:
    target: str
    crawl_rows: list[dict[str, Any]] = field(default_factory=list)
    results: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    technologies: list[str] = field(default_factory=list)
    duration_seconds: float = 0.0
    scan_id: int | None = None
    risk_score: float = 0.0
    @property
    def urls(self): return [str(r['url']) for r in self.crawl_rows if r.get('url') and not r.get('error')]

class RavenOrchestrator:
    """Single async execution path for discovery, inspection, persistence and reports."""
    def __init__(self, config, *, event_bus: EventBus | None = None):
        self.config=config; self.events=event_bus or EventBus()

    async def _emit(self, topic, **data): await self.events.publish(Event(topic,data))

    async def full_passive(self, target: str, *, output_dir: str|Path, scope: Scope|None=None) -> ScanRun:
        raise RuntimeError("Scanner de vulnerabilidades descontinuado; nenhum teste será executado. Use crawler somente para descoberta autorizada.")

    async def full_passive_many(self, targets, *, output_dir: str|Path, scope: Scope|None=None) -> list[ScanRun]:
        """Retired orchestration path; fail before creating output."""
        raise RuntimeError("Scanner de vulnerabilidades descontinuado; nenhum teste será executado. Use crawler somente para descoberta autorizada.")

def _dedupe(findings):
    seen=set(); out=[]
    for f in findings:
        k=(f.get('id',f.get('name','')),f.get('url',''),f.get('parameter',''))
        if k not in seen: seen.add(k); out.append(f)
    return out

def _risk_score(findings):
    # Severity-weighted saturation: one confirmed critical issue is never diluted by INFO noise.
    weights={'CRITICAL':10,'HIGH':7,'MEDIUM':4,'LOW':1,'INFO':0}
    fs=[f for f in findings if str(f.get('severity','INFO')).upper()!='INFO']
    if not fs: return 0.0
    score=sum(weights.get(str(f.get('severity','INFO')).upper(),0) for f in fs)
    return round(min(10.0,score/2.0),1)
