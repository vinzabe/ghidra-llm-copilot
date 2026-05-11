"""Ghidra LLM Copilot — drive Ghidra headless, send decompiled
functions through an LLM, write annotations back."""
__version__ = "0.1.0"

from .ranker import score_function, rank_functions, FunctionRecord
from .annotate import LLMAnnotator, AnnotationResult
from .cache import AnalysisCache
from .runner import GhidraRunner
