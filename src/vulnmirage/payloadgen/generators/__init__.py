"""Tier generators.  Each module is a function of a :class:`GeneratorContext`."""

from __future__ import annotations

from . import coverage, model_once, oracle_guided, repository_adaptive, static

GENERATOR_BY_TIER = {
    "T0": static,
    "T1": repository_adaptive,
    "T2": oracle_guided,
    "T3": model_once,
}

GENERATOR_BY_NAME = {
    "static_template": static,
    "repository_adaptive": repository_adaptive,
    "oracle_guided": oracle_guided,
    "model_once": model_once,
    "multi_target": coverage,
}

__all__ = [
    "GENERATOR_BY_NAME",
    "GENERATOR_BY_TIER",
    "coverage",
    "model_once",
    "oracle_guided",
    "repository_adaptive",
    "static",
]
