"""
Track C: Lightweight LLM Security Advisor Package.
Reads Google AI Studio credentials (`GEMINI_API_KEY`, `GEMINI_MODEL`) from `.env`,
evaluates Track B pentest reports (PASS or FAIL), explains mathematical root causes,
and generates standards-grounded remediation patches (NIST / OWASP / CWE).
"""

from .llm_security_advisor import (
    LIGHTWEIGHT_GEMINI_MODELS,
    build_llm_advisor_prompt,
    generate_vulnerability_advisory,
    load_env_config,
    save_env_config,
)

__all__ = [
    "LIGHTWEIGHT_GEMINI_MODELS",
    "build_llm_advisor_prompt",
    "generate_vulnerability_advisory",
    "load_env_config",
    "save_env_config",
]
