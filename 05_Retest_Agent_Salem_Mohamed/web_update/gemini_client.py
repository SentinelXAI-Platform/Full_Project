"""
gemini_client.py
-----------------
Robust wrapper around Google Gemini API for the Retest agent.
Supports both `google.genai` and legacy `google.generativeai` packages.

Secret Handling:
  Reads GEMINI_API_KEY from environment variables only.
  Never passes keys in code or logs.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, Optional
from dotenv import load_dotenv

load_dotenv()
load_dotenv(os.path.join(os.path.dirname(__file__), "..", "..", "03_Pentesting_Agent_Ibrahim_Mohamed", ".env"))


class GeminiCallError(RuntimeError):
    """Raised when Gemini API cannot be reached or reply is invalid JSON."""


_JSON_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.MULTILINE)


def _strip_fences(text: str) -> str:
    """Strips markdown code fences (```json ... ```) if returned by the model."""
    return _JSON_FENCE_RE.sub("", text).strip()


class GeminiClient:
    def __init__(
        self,
        model_name: str = "gemini-2.5-flash",
        api_key: Optional[str] = None,
        temperature: float = 0.1,
        max_output_tokens: int = 8192,
    ) -> None:
        self.api_key = api_key or os.environ.get("GEMINI_API_KEY")
        self.model_name = model_name
        self.temperature = temperature
        self.max_output_tokens = max_output_tokens
        self._init_sdk()

    def _init_sdk(self) -> None:
        if not self.api_key:
            # We allow instantiation without key for mock/testing, but error on call
            return

        self._sdk_type = None

        # Try google.genai first
        try:
            from google import genai
            self._genai_client = genai.Client(api_key=self.api_key)
            self._sdk_type = "google.genai"
            return
        except (ImportError, Exception):
            pass

        # Fallback to google.generativeai
        try:
            import google.generativeai as legacy_genai
            legacy_genai.configure(api_key=self.api_key)
            self._legacy_model = legacy_genai.GenerativeModel(
                model_name=self.model_name,
                generation_config={
                    "temperature": self.temperature,
                    "max_output_tokens": self.max_output_tokens,
                    "response_mime_type": "application/json",
                },
            )
            self._sdk_type = "google.generativeai"
            return
        except Exception as exc:
            raise GeminiCallError(f"Failed to configure Gemini SDK: {exc}") from exc

    def generate_json(self, system_prompt: str, user_prompt: str) -> Dict[str, Any]:
        """Calls Gemini and returns parsed JSON object."""
        if not self.api_key:
            raise GeminiCallError(
                "GEMINI_API_KEY is not set. Provide it via environment variable "
                "before running the Retest agent."
            )

        raw_text = ""
        try:
            if self._sdk_type == "google.genai":
                response = self._genai_client.models.generate_content(
                    model=self.model_name,
                    contents=user_prompt,
                    config={
                        "system_instruction": system_prompt,
                        "temperature": self.temperature,
                        "response_mime_type": "application/json",
                    },
                )
                raw_text = response.text or ""
            elif self._sdk_type == "google.generativeai":
                response = self._legacy_model.generate_content(
                    [
                        {"role": "user", "parts": [system_prompt + "\n\n" + user_prompt]},
                    ]
                )
                raw_text = getattr(response, "text", "") or ""
            else:
                # Re-attempt initialization
                self._init_sdk()
                return self.generate_json(system_prompt, user_prompt)
        except Exception as exc:
            raise GeminiCallError(f"Gemini API request failed: {exc}") from exc

        if not raw_text.strip():
            raise GeminiCallError("Gemini returned an empty response.")

        cleaned = _strip_fences(raw_text)
        try:
            return json.loads(cleaned)
        except json.JSONDecodeError as exc:
            raise GeminiCallError(
                f"Gemini response was not valid JSON: {exc}\nRaw response:\n{raw_text[:1500]}"
            ) from exc
