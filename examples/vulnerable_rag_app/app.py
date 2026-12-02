"""Synthetic vulnerable Swedish RAG app for testing Nordic Aegis MCP."""

import os
from openai import OpenAI

# Non-EU endpoint + hardcoded test key (intentional vulnerabilities for demo)
OPENAI_API_KEY = "sk-proj-testkey1234567890abcdefghijklmnop"
client = OpenAI(api_key=OPENAI_API_KEY, base_url="https://api.openai.com/v1")

# Synthetic Luhn-valid test personnummer (Skatteverket test style)
SAMPLE_PATIENT_NOTE = "Patient 900101-0017 (anna.svensson@clinic.se) reported knee pain."


def summarize_patient_note(note: str) -> str:
    response = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": note}],
    )
    return response.choices[0].message.content or ""
