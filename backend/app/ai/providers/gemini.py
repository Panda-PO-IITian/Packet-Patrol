"""Gemini AI Provider using the google-genai SDK targeting gemini-3.8-flash."""

import json
import logging
from typing import Any

from app.ai.providers.base import AIProvider
from app.ai.schemas import (
    InvestigationResult,
    ReportDraftingResult,
    ResponsePlanningResult,
    TriageResult,
)
from app.core.config import settings

logger = logging.getLogger(__name__)


class MalformedAIOutputError(ValueError):
    """Raised when an AI provider produces malformed or unvalidated schema output."""

    pass


class GeminiProvider(AIProvider):
    """
    Live Gemini AI Provider using the official google-genai SDK.
    Targets gemini-3.8-flash with structured JSON response schema enforcement.
    Fully optional; gracefully reports unavailable if credentials are not configured.
    Strictly enforces schema validation and rejects invalid/unsupported output.
    """

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
    ):
        self._api_key = api_key if api_key is not None else settings.GEMINI_API_KEY
        self._model = model or getattr(settings, "GEMINI_MODEL", "gemini-3.8-flash") or "gemini-3.8-flash"
        self._client = None

    @property
    def provider_name(self) -> str:
        return "gemini"

    @property
    def display_mode(self) -> str:
        return "GEMINI AI MODE"

    @property
    def model_name(self) -> str:
        return self._model or "gemini-3.8-flash"

    async def is_available(self) -> bool:
        """Gemini is operational only when API key is explicitly configured."""
        return bool(self._api_key and len(self._api_key.strip()) > 0)

    def _get_client(self):
        if not self._client:
            if not self._api_key:
                raise RuntimeError(
                    "Gemini Provider cannot be invoked: GEMINI_API_KEY is not configured."
                )
            try:
                from google import genai

                self._client = genai.Client(api_key=self._api_key)
            except ImportError as e:
                raise RuntimeError(
                    "google-genai library is not installed in the backend environment."
                ) from e
        return self._client

    @staticmethod
    def _scrub_secrets(text: str, secret_key: str | None) -> str:
        """Defensive scrubbing to ensure API credentials are never logged or returned."""
        if not secret_key or len(secret_key) < 6:
            return text
        return text.replace(secret_key, "[REDACTED_API_KEY]")

    @staticmethod
    def _clean_json_text(text: str) -> str:
        """Strip markdown fences if present in model output."""
        cleaned = text.strip()
        if cleaned.startswith("```json"):
            cleaned = cleaned[7:]
        elif cleaned.startswith("```"):
            cleaned = cleaned[3:]
        if cleaned.endswith("```"):
            cleaned = cleaned[:-3]
        return cleaned.strip()

    async def _generate_content_resilient(
        self,
        contents: str,
        system_instruction: str,
        response_schema: Any,
    ) -> str:
        client = self._get_client()
        from google.genai import types

        candidates = [self._model]
        fallback_models = [
            "gemini-3.5-flash",
            "gemini-3.1-flash-lite",
            "gemini-3.5-flash-lite",
            "gemini-3-flash-preview",
        ]
        for m in fallback_models:
            if m not in candidates:
                candidates.append(m)

        last_error = None
        for candidate in candidates:
            try:
                config = types.GenerateContentConfig(
                    system_instruction=system_instruction,
                    response_mime_type="application/json",
                    response_schema=response_schema,
                    temperature=0.1,
                    automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
                )
                response = await client.aio.models.generate_content(
                    model=candidate,
                    contents=contents,
                    config=config,
                )
                raw_text = self._clean_json_text(response.text or "{}")
                if raw_text and raw_text != "{}":
                    if candidate != self._model:
                        logger.info("Gemini call succeeded using fallback model: %s", candidate)
                    return raw_text
            except Exception as e:
                last_error = e
                err_msg = str(e)
                if any(k in err_msg for k in ("503", "UNAVAILABLE", "429", "RESOURCE_EXHAUSTED", "high demand")):
                    logger.warning(
                        "Gemini model %s unavailable (%s). Trying next fallback candidate...",
                        candidate,
                        type(e).__name__,
                    )
                    continue
                raise e

        raise last_error

    async def triage(self, raw_input: str, metadata: dict[str, Any]) -> TriageResult:
        system_prompt = (
            "You are an expert regulated banking SOC AI Orchestrator. "
            "Analyze the untrusted incident telemetry and produce valid JSON strictly conforming "
            "to the TriageResult schema. You MUST distinguish confirmed EVIDENCE from analytical INFERENCE "
            "and actionable RECOMMENDATION. When evidence is insufficient, you must set is_supported=False "
            "and output 'Insufficient evidence — analyst verification required.' Never invent facts."
        )
        user_prompt = json.dumps({"raw_input": raw_input, "metadata": metadata}, default=str)

        try:
            raw_content = await self._generate_content_resilient(
                contents=user_prompt,
                system_instruction=system_prompt,
                response_schema=TriageResult,
            )
            result = TriageResult.model_validate_json(raw_content)
            result.display_mode = self.display_mode
            return result
        except Exception as e:
            scrubbed_err = type(e).__name__
            logger.error("Gemini triage failed or produced invalid schema: %s", scrubbed_err)
            raise MalformedAIOutputError(
                f"Gemini AI output rejected: Failed schema validation: {scrubbed_err}"
            ) from e

    async def investigate(self, incident_data: dict[str, Any]) -> InvestigationResult:
        system_prompt = (
            "You are an expert regulated banking SOC AI Orchestrator performing deep forensic investigation. "
            "Correlate verified indicators against MITRE ATT&CK techniques. "
            "Produce valid JSON strictly conforming to the InvestigationResult schema."
        )
        user_prompt = json.dumps(incident_data, default=str)

        try:
            raw_content = await self._generate_content_resilient(
                contents=user_prompt,
                system_instruction=system_prompt,
                response_schema=InvestigationResult,
            )
            result = InvestigationResult.model_validate_json(raw_content)
            result.display_mode = self.display_mode
            return result
        except Exception as e:
            scrubbed_err = type(e).__name__
            raise MalformedAIOutputError(
                f"Gemini AI output rejected: Investigation schema validation failed: {scrubbed_err}"
            ) from e

    async def plan_response(self, incident_data: dict[str, Any]) -> ResponsePlanningResult:
        system_prompt = (
            "You are an expert regulated banking SOC AI Orchestrator generating response recommendations. "
            "Every action MUST be marked for human approval with safety disclaimer: "
            "'SIMULATED ACTION — No production system was modified.' "
            "Produce valid JSON strictly conforming to ResponsePlanningResult schema."
        )
        user_prompt = json.dumps(incident_data, default=str)

        try:
            raw_content = await self._generate_content_resilient(
                contents=user_prompt,
                system_instruction=system_prompt,
                response_schema=ResponsePlanningResult,
            )
            result = ResponsePlanningResult.model_validate_json(raw_content)
            result.display_mode = self.display_mode
            return result
        except Exception as e:
            scrubbed_err = type(e).__name__
            raise MalformedAIOutputError(
                f"Gemini AI output rejected: Response planning schema validation failed: {scrubbed_err}"
            ) from e

    async def draft_report(self, incident_data: dict[str, Any]) -> ReportDraftingResult:
        system_prompt = (
            "You are an expert regulated banking SOC AI Orchestrator drafting an audit-grade Incident Report. "
            "Ground the report strictly on verified database facts. "
            "Produce valid JSON strictly conforming to ReportDraftingResult schema."
        )
        user_prompt = json.dumps(incident_data, default=str)

        try:
            raw_content = await self._generate_content_resilient(
                contents=user_prompt,
                system_instruction=system_prompt,
                response_schema=ReportDraftingResult,
            )
            result = ReportDraftingResult.model_validate_json(raw_content)
            result.display_mode = self.display_mode
            return result
        except Exception as e:
            scrubbed_err = type(e).__name__
            raise MalformedAIOutputError(
                f"Gemini AI output rejected: Report drafting schema validation failed: {scrubbed_err}"
            ) from e
