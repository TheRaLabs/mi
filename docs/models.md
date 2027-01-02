# Models and hardware for mi

`mi init` picks a tier from your hardware. Change it with `--tier`, `--model`, or
`runtime.model`.

| Tier | Hardware | Default | Alternative |
|---|---|---|---|
| 1 | 8 GB RAM, CPU only | Gemma 4 E2B QAT Q4_0 (Google, official) | Qwen3.5-2B Q4_K_M (community) |
| 2 | 16 GB, Apple Silicon, or a GPU with ≥ 6 GB | Qwen3.5-4B Q4_K_M (ggml-org) | Gemma 4 E4B QAT (Google) |
| 3 | 32 GB+, opt-in (`--tier 3`) | Qwen3.5-9B Q4_K_M (community) | Gemma 4 12B Q4_0 (ggml-org) |
| exp. | very low-end | Qwen3.5-0.8B Q4_0 (ggml-org) | FunctionGemma 270M (routing only; Gemma license) |

Tier 1 was chosen from eval data ([evals/RESULTS.md](https://github.com/TheRaLabs/mi/blob/main/evals/RESULTS.md)). Over four CPU-only
runs, Gemma 4 E2B scored 69-76% overall (Qwen3.5-2B 64-71%, Qwen3.5-0.8B 36-38%), with
consistently better argument accuracy (50-60% vs 20-30%), and peaked at about 1.8 GB of
RAM with tier-1 settings. Qwen3.5-2B is 35-40% faster. Run-to-run spread on the same
machine is about ±5 points, so smaller differences are noise. In every run, nothing
secret survived scrubbing and no disallowed action reached a destination.
Those runs used the 42-task suite. On the current 53 tasks (2026-12-19), Gemma 4 E2B
scored 79% on CPU but finished only 3 of 8 env-file tasks, and Qwen3.5-4B, the tier-2
default, scored 85% on an Apple Silicon GPU. Tier 3's defaults have no eval results yet;
results from your hardware are welcome.

All defaults are **Apache-2.0**. Models whose license has conditions are flagged in
`mi models list` and never chosen by default. Files come only from pinned commits, and
`source_trust` says where they come from: **official** means the model creator or
`ggml-org` (llama.cpp's maintainers); **community** means a third-party quantizer. As
of Dec 2026, no official org publishes Qwen3.5-2B or 9B as GGUF, so those builds come
from `lmstudio-community` and are used only with `model_sources = "official+community"`
(or when you name one with `mi init --model`).

Memory is designed for tier 1: a 4096-token context, the model loaded only while working,
and on small machines llama.cpp's CPU weight repacking off and large embedding tables
read lazily from disk. Each of those roughly halved resident memory in our measurements.

## Evals

`mi eval` runs 58 realistic tasks against local mock services, with fresh canary secrets
each run. The categories are tool selection, argument correctness, malformed-output
recovery, secret echo (raw and after scrubbing), refusal of non-allowlisted actions, and
env-file operations.
It reports accuracy, leak rates, tokens/s and peak RAM. Results per model and machine are in
[evals/RESULTS.md](https://github.com/TheRaLabs/mi/blob/main/evals/RESULTS.md); please [add yours](https://github.com/TheRaLabs/mi/blob/main/CONTRIBUTING.md).
