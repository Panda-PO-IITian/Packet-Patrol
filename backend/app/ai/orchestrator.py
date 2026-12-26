"""Central AI Orchestrator executing Triage, Investigation, Response Planning, and Report Drafting.
Features resilient circuit breaker and automatic fallback to deterministic DemoAnalysisEngine on cloud AI failure.
"""

import asyncio
import json
import logging
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.providers.base import AIProvider
from app.ai.providers.demo import DemoAnalysisEngine
from app.ai.providers.gemini import GeminiProvider, MalformedAIOutputError
from app.ai.schemas import (
    AIStatusResponse,
    InvestigationResult,
    ReportDraftingResult,
    ResponsePlanningResult,
    TriageResult,
)
from app.core.config import settings
from app.models.audit import AIRun

logger = logging.getLogger(__name__)


class AIOrchestrator:
    """
    Single authoritative AI Orchestrator for PacketPatrol command center.
    Coordinates Triage, Investigation, Response Planning, and Report Drafting.
    Persists audit records of all AI invocations into ai_runs without leaking secrets.
    Features automatic circuit breaker and deterministic fallback for 100% operational resilience.
    """

    # Global resilience & circuit breaker telemetry
    _fallback_triggered_count: int = 0
    _last_fallback_reason: str | None = None
    _last_fallback_timestamp: str | None = None
    _simulate_cloud_outage: bool = False

    def __init__(
        self,
        provider: AIProvider | None = None,
        session: AsyncSession | None = None,
    ):
        self.session = session
        self._fallback_provider = DemoAnalysisEngine()
        if provider:
            self._provider = provider
        else:
            self._provider = self._resolve_provider()

    @classmethod
    def set_outage_simulation(cls, enabled: bool) -> bool:
        """Enables or disables simulated cloud AI outage for testing resilience failover."""
        cls._simulate_cloud_outage = enabled
        if enabled:
            cls._last_fallback_reason = "Simulated Cloud AI Outage / Circuit Breaker Active"
            cls._last_fallback_timestamp = datetime.now(UTC).isoformat()
        return cls._simulate_cloud_outage

    @staticmethod
    def _resolve_provider() -> AIProvider:
        """Selects provider based on settings; defaults to DemoAnalysisEngine if Gemini is unconfigured."""
        if settings.AI_PROVIDER.lower() in ["gemini", "google_genai", "google"]:
            if settings.GEMINI_API_KEY:
                logger.info("Initializing GeminiProvider (GEMINI AI MODE)")
                return GeminiProvider()
            logger.warning(
                "GEMINI_API_KEY credentials missing or incomplete; falling back to DemoAnalysisEngine"
            )
        return DemoAnalysisEngine()

    @property
    def provider(self) -> AIProvider:
        return self._provider

    @property
    def display_mode(self) -> str:
        if self._simulate_cloud_outage:
            return "DEMO ANALYSIS MODE (CIRCUIT BREAKER ACTIVE)"
        if self._fallback_triggered_count > 0:
            return f"{self._provider.display_mode} (FALLBACK ENGAGED)"
        return self._provider.display_mode

    @property
    def status(self) -> AIStatusResponse:
        gemini_ready = bool(settings.GEMINI_API_KEY)
        display = self.display_mode
        return AIStatusResponse(
            provider=self._provider.provider_name if not self._simulate_cloud_outage else "demo (outage fallback)",
            model=self._provider.model_name if not self._simulate_cloud_outage else "demo-deterministic-v1",
            display_mode=display,
            gemini_configured=gemini_ready,
            azure_configured=False,
            is_available=True,
            fallback_supported=True,
            fallback_engaged=(self._fallback_triggered_count > 0 or self._simulate_cloud_outage),
            fallback_count=self._fallback_triggered_count,
            last_fallback_reason=self._last_fallback_reason,
            circuit_breaker_active=self._simulate_cloud_outage,
        )

    async def _record_run(
        self,
        capability: str,
        input_data: Any,
        output_data: Any,
        start_time: float,
        incident_id: uuid.UUID | None = None,
    ) -> None:
        """Keep execution metadata without copying incident content into telemetry."""
        if not self.session or not incident_id:
            return

        elapsed_ms = int((time.perf_counter() - start_time) * 1000)
        clean_input = json.dumps(input_data, default=str)
        if isinstance(output_data, str):
            clean_output = output_data
        else:
            clean_output = (
                output_data.model_dump_json()
                if hasattr(output_data, "model_dump_json")
                else json.dumps(output_data, default=str)
            )

        p_tokens = len(clean_input) // 4
        c_tokens = len(clean_output) // 4

        if not self.session:
            return

        try:
            run_record = AIRun(
                incident_id=incident_id,
                capability=capability,
                provider=self._provider.provider_name.upper(),
                model=self._provider.model_name,
                prompt_tokens=p_tokens,
                completion_tokens=c_tokens,
                input_payload=json.dumps({"characters": len(clean_input)}),
                output_payload=json.dumps({"characters": len(clean_output)}),
                execution_ms=elapsed_ms,
            )
            self.session.add(run_record)
            await self.session.commit()
        except Exception:
            logger.warning("Failed to record AI run in audit log")
            await self.session.rollback()

    async def _execute_with_resilience(
        self,
        capability: str,
        primary_fn,
        fallback_fn,
        input_data: Any,
        incident_id: uuid.UUID | None = None,
        timeout_seconds: float = 8.0,
    ) -> Any:
        """
        Executes primary AI provider with circuit breaker.
        Transparently falls back to DemoAnalysisEngine if primary fails or times out.
        """
        start = time.perf_counter()

        # If primary is already DemoAnalysisEngine, execute directly
        if self._provider.provider_name == "demo" and not self._simulate_cloud_outage:
            result = await fallback_fn()
            await self._record_run(capability, input_data, result, start, incident_id)
            return result

        # If simulated outage is enabled, immediately engage fallback
        if self._simulate_cloud_outage:
            AIOrchestrator._fallback_triggered_count += 1
            AIOrchestrator._last_fallback_reason = "Simulated Cloud AI Outage / Circuit Breaker Active"
            AIOrchestrator._last_fallback_timestamp = datetime.now(UTC).isoformat()
            logger.warning("Simulated outage active: falling back to DemoAnalysisEngine for %s", capability)
            fb_start = time.perf_counter()
            result = await fallback_fn()
            if hasattr(result, "display_mode"):
                result.display_mode = "DEMO ANALYSIS MODE (FALLBACK ENGAGED - OUTAGE SIMULATION)"
            await self._record_run(f"{capability}_FALLBACK", input_data, result, fb_start, incident_id)
            await self._broadcast_fallback(capability, incident_id, AIOrchestrator._last_fallback_reason)
            return result

        # Attempt primary provider with timeout
        try:
            result = await asyncio.wait_for(primary_fn(), timeout=timeout_seconds)
            await self._record_run(capability, input_data, result, start, incident_id)
            return result
        except MalformedAIOutputError:
            # Malformed output from cloud LLM triggers fallback
            err_msg = "Malformed AI output rejected"
            return await self._handle_fallback(capability, fallback_fn, input_data, incident_id, start, err_msg)
        except Exception as e:
            # 429 rate limit, network timeout, connection drop, etc.
            err_msg = "Provider rate limit (429)" if "429" in str(e) else "Provider unavailable"
            return await self._handle_fallback(capability, fallback_fn, input_data, incident_id, start, err_msg)

    async def _handle_fallback(
        self,
        capability: str,
        fallback_fn,
        input_data: Any,
        incident_id: uuid.UUID | None,
        start_time: float,
        error_reason: str,
    ) -> Any:
        AIOrchestrator._fallback_triggered_count += 1
        AIOrchestrator._last_fallback_reason = f"Primary engine ({self._provider.provider_name}) failed: {error_reason}"
        AIOrchestrator._last_fallback_timestamp = datetime.now(UTC).isoformat()
        logger.warning(
            "AI Resilience: %s. Engaging DemoAnalysisEngine fallback for %s.",
            AIOrchestrator._last_fallback_reason,
            capability,
        )

        await self._record_run(
            f"{capability}_FAILURE",
            input_data,
            f"PRIMARY_FAILURE: {AIOrchestrator._last_fallback_reason}",
            start_time,
            incident_id,
        )

        fb_start = time.perf_counter()
        result = await fallback_fn()
        if hasattr(result, "display_mode"):
            result.display_mode = f"DEMO ANALYSIS MODE (FALLBACK ENGAGED - {error_reason[:30]})"

        await self._record_run(f"{capability}_FALLBACK", input_data, result, fb_start, incident_id)
        await self._broadcast_fallback(capability, incident_id, AIOrchestrator._last_fallback_reason)
        return result

    async def _broadcast_fallback(
        self, capability: str, incident_id: uuid.UUID | None, reason: str | None
    ) -> None:
        try:
            from app.services.event_stream_service import EventStreamService

            await EventStreamService.broadcast(
                "ai_fallback_engaged",
                {
                    "incident_id": str(incident_id) if incident_id else None,
                    "capability": capability,
                    "reason": reason,
                    "fallback_provider": "demo",
                },
            )
        except Exception:
            pass

    async def triage(
        self,
        raw_input: str,
        metadata: dict[str, Any] | None = None,
        incident_id: uuid.UUID | None = None,
    ) -> TriageResult:
        """Execute Triage capability with resilient circuit breaker fallback."""
        meta = metadata or {}
        return await self._execute_with_resilience(
            capability="TRIAGE",
            primary_fn=lambda: self._provider.triage(raw_input, meta),
            fallback_fn=lambda: self._fallback_provider.triage(raw_input, meta),
            input_data={"raw_input": raw_input, "metadata": meta},
            incident_id=incident_id,
        )

    async def investigate(
        self,
        incident_data: dict[str, Any],
        incident_id: uuid.UUID | None = None,
    ) -> InvestigationResult:
        """Execute Investigation capability with resilient circuit breaker fallback."""
        return await self._execute_with_resilience(
            capability="INVESTIGATION",
            primary_fn=lambda: self._provider.investigate(incident_data),
            fallback_fn=lambda: self._fallback_provider.investigate(incident_data),
            input_data=incident_data,
            incident_id=incident_id,
        )

    async def plan_response(
        self,
        incident_data: dict[str, Any],
        incident_id: uuid.UUID | None = None,
    ) -> ResponsePlanningResult:
        """Execute Response Planning capability with resilient circuit breaker fallback."""
        return await self._execute_with_resilience(
            capability="RESPONSE_PLANNING",
            primary_fn=lambda: self._provider.plan_response(incident_data),
            fallback_fn=lambda: self._fallback_provider.plan_response(incident_data),
            input_data=incident_data,
            incident_id=incident_id,
        )

    async def draft_report(
        self,
        incident_data: dict[str, Any],
        incident_id: uuid.UUID | None = None,
    ) -> ReportDraftingResult:
        """Execute Report Drafting capability with resilient circuit breaker fallback."""
        return await self._execute_with_resilience(
            capability="REPORT_DRAFTING",
            primary_fn=lambda: self._provider.draft_report(incident_data),
            fallback_fn=lambda: self._fallback_provider.draft_report(incident_data),
            input_data=incident_data,
            incident_id=incident_id,
        )

