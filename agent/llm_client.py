"""Groq LLM client helper for AegisAI-SOC."""

import os
from typing import Optional
from dotenv import load_dotenv
from langchain_groq import ChatGroq

load_dotenv(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".env")))

DEFAULT_GROQ_MODEL = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")


def get_llm(temperature: float = 0.1) -> Optional[ChatGroq]:
    """Return a configured ChatGroq instance if GROQ_API_KEY is present, else None."""
    api_key = os.getenv("GROQ_API_KEY", "").strip()
    if not api_key:
        return None
    return ChatGroq(
        api_key=api_key,
        model=DEFAULT_GROQ_MODEL,
        temperature=temperature,
    )

