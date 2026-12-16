"""Mediciones locales por acción de SQLite con verificación independiente."""

from .engine import ActionDB, compare
from .scenarios import run_demo

__all__ = ["ActionDB", "compare", "run_demo"]
