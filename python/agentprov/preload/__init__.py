"""Preload sitecustomize helper package for AgentProvenance Python T2 hooks."""
from pathlib import Path


def preload_dir() -> str:
    """Return the absolute directory containing sitecustomize.py for PYTHONPATH."""
    return str(Path(__file__).resolve().parent)
