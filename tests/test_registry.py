import re

import pytest

from mi_bot import registry

REG = registry.load()


def test_every_model_entry_is_complete_and_pinned():
    for model in REG.models.values():
        assert re.fullmatch(r"[0-9a-f]{64}", model.sha256), model.id
        assert re.fullmatch(r"[0-9a-f]{40}", model.commit), model.id
        assert (
            model.url == f"https://huggingface.co/{model.repo}/resolve/{model.commit}/{model.file}"
        )
        assert "/main/" not in model.url and "latest" not in model.url
        assert model.size > 0 and model.ram_budget_mb > 0
        assert model.source_trust in ("official", "community")
        assert model.license


def test_every_asset_is_pinned_to_the_build():
    for asset in REG.assets.values():
        assert f"/download/{REG.llama_build}/" in asset.url
        assert asset.url.startswith("https://github.com/ggml-org/llama.cpp/releases/download/")
        assert re.fullmatch(r"[0-9a-f]{64}", asset.sha256)


def test_official_sources_are_official_orgs():
    official_orgs = {"ggml-org", "google", "Qwen"}
    for model in REG.models.values():
        org = model.repo.split("/")[0]
        assert (model.source_trust == "official") == (org in official_orgs), model.id


@pytest.mark.parametrize("policy", ["official", "official+community"])
@pytest.mark.parametrize("tier", [1, 2, 3])
def test_defaults_obey_policy_and_licenses(tier, policy):
    model = REG.default_model(tier, policy)
    assert not model.license_conditions
    assert model.license in ("Apache-2.0", "MIT")
    assert not model.experimental
    if policy == "official":
        assert model.source_trust == "official"


def test_conditional_license_is_never_a_candidate():
    for candidates in REG.tiers.values():
        for model_id in candidates:
            assert not REG.models[model_id].license_conditions
    assert REG.models["functiongemma-270m"].license_conditions


def test_tier_candidates_exist():
    for candidates in REG.tiers.values():
        for model_id in candidates:
            assert model_id in REG.models
