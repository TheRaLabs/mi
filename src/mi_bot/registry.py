"""Typed access to registry.toml: models, llama.cpp assets, tier defaults."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any


@dataclass(frozen=True)
class Model:
    id: str
    display: str
    arch: str
    params_b: float
    quant: str
    repo: str
    commit: str
    file: str
    url: str
    size: int
    sha256: str
    license: str
    license_conditions: bool
    source_trust: str
    source_org: str
    upstream: str
    ram_budget_mb: int
    ram_budget_measured: bool
    ctx_default: int
    experimental: bool
    notes: str = ""

    def allowed_by(self, policy: str) -> bool:
        return self.source_trust == "official" or policy == "official+community"


@dataclass(frozen=True)
class Asset:
    key: str
    url: str
    size: int
    sha256: str


@dataclass(frozen=True)
class Registry:
    llama_release: str
    llama_build: str
    assets: dict[str, Asset]
    models: dict[str, Model]
    tiers: dict[int, tuple[str, ...]]

    def default_model(self, tier: int, policy: str) -> Model:
        for model_id in self.tiers[tier]:
            model = self.models[model_id]
            if model.allowed_by(policy) and not model.license_conditions:
                return model
        raise LookupError(f"no tier-{tier} model is allowed by model_sources={policy!r}")

    def model(self, model_id: str) -> Model:
        if model_id not in self.models:
            raise LookupError(f"unknown model {model_id!r}; see `mi models list`")
        return self.models[model_id]


def parse(data: dict[str, Any]) -> Registry:
    llama = data["llama_cpp"]
    assets = {key: Asset(key, **raw) for key, raw in llama["assets"].items()}
    models = {mid: Model(id=mid, **raw) for mid, raw in data["models"].items()}
    tiers = {int(k): tuple(v["candidates"]) for k, v in data["tiers"].items()}
    return Registry(llama["release"], llama["build"], assets, models, tiers)


@cache
def load() -> Registry:
    text = resources.files("mi_bot").joinpath("registry.toml").read_text(encoding="utf-8")
    return parse(tomllib.loads(text))
