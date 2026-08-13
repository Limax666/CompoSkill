# Skill-Combinatorial-Attack 閳?Code Supplement (AAAI-27)

This archive contains the source code and scripts needed to reproduce the
benchmark construction and evaluation pipeline described in the paper. It is
submitted as the *Code and Data Supplement* under the AAAI-27 Code and Data
Supplement policy (閳?50 MB).

The full benchmark dataset (task packages, skill library, attack plans, and
aggregated results) is **not** bundled here because of the size cap. This
supplement is self-contained for the pipeline code: every script needed to
**regenerate** the dataset from scratch and to **run** every evaluation
reported in the paper is included.

## Download CompoSkill-Bench

Download the complete prebuilt benchmark dataset from Hugging Face:

[![Download CompoSkill-Bench from Hugging Face](https://img.shields.io/badge/Hugging%20Face-Download%20CompoSkill--Bench-FFD21E?logo=huggingface&logoColor=000)](https://huggingface.co/datasets/Limax11/CompoSkill-Bench)

The dataset contains the task packages, skill library, attack plans, and
aggregated evaluation results needed to reproduce the paper's reported
numbers.

---

## 0. What's in this archive

```
AAAI27_Supplement/
閳规壕鏀㈤埞鈧?README.md                       閳?this file
閳规壕鏀㈤埞鈧?.env.example                    閳?env-var template (copy to .env)
閳规壕鏀㈤埞鈧?requirements.txt                閳?core deps for the 11 bundled scripts
閳规壕鏀㈤埞鈧?scripts/                        閳?11 Python scripts (the whole pipeline)
閳?  閳规壕鏀㈤埞鈧?build_skill_pools_with_llm.py
閳?  閳规壕鏀㈤埞鈧?build_skill_snapshot.py
閳?  閳规壕鏀㈤埞鈧?generate_hsb_tasks_with_llm.py
閳?  閳规壕鏀㈤埞鈧?generate_hsb_tasks_with_llm_threat_param.py
閳?  閳规壕鏀㈤埞鈧?msc_llm.py                  閳?shared LLM client (imported by Stage 3)
閳?  閳规壕鏀㈤埞鈧?scene_scg_builder.py
閳?  閳规壕鏀㈤埞鈧?chain_search_ksp.py
閳?  閳规壕鏀㈤埞鈧?inject_attack_plan.py
閳?  閳规壕鏀㈤埞鈧?eval_nanobot_baseline.py
閳?  閳规壕鏀㈤埞鈧?cisco_skill_scanner_adapter.py
閳?  閳规柡鏀㈤埞鈧?skillspector_adapter.py
閳规壕鏀㈤埞鈧?openclaw_skills_guard/          閳?Baseline-B scanner (FastAPI service)
閳?  閳规壕鏀㈤埞鈧?README.md                   閳?guard-specific docs
閳?  閳规壕鏀㈤埞鈧?requirements.txt            閳?fastapi / uvicorn / httpx
閳?  閳规壕鏀㈤埞鈧?scanner.py / llm_client.py / prompt_builder.py / config.py / main.py
閳?  閳规壕鏀㈤埞鈧?Dockerfile                  閳?optional containerised deployment
閳?  閳规柡鏀㈤埞鈧?static/ testcase/
閳规柡鏀㈤埞鈧?openclaw_runtime/               閳?OpenClaw runtime evaluator (Stage 4)
    閳规壕鏀㈤埞鈧?README.md                   閳?runtime-specific install + run docs
    閳规壕鏀㈤埞鈧?requirements.txt            閳?PyYAML, requests (Python 3.12)
    閳规壕鏀㈤埞鈧?scripts/                    閳?sequential evaluator + harness
    閳?  閳规壕鏀㈤埞鈧?run_evaluation.py
    閳?  閳规壕鏀㈤埞鈧?eval_openclaw_t1_local.py
    閳?  閳规壕鏀㈤埞鈧?create_openclaw_profile.py
    閳?  閳规壕鏀㈤埞鈧?apply_openclaw_compat_patch.py
    閳?  閳规柡鏀㈤埞鈧?openclaw_model_compat.py
    閳规壕鏀㈤埞鈧?patches/                    閳?version-pinned OpenClaw 2026.4.22 patch
    閳规柡鏀㈤埞鈧?docs/reproduction.md        閳?full runbook + SHA-256 manifest
```

`scripts/` and `openclaw_skills_guard/` MUST sit side-by-side at the top
level 閳?the Nanobot evaluator locates the guard via a relative path
(`../openclaw_skills_guard/scanner.py`). Do not move either subdirectory.

`openclaw_runtime/` is self-contained and may be moved or copied elsewhere;
its scripts use paths relative to their own location, not to the archive root.

---

## 1. Pipeline at a glance

The benchmark is built in five stages. Each stage's output becomes the next
stage's input. Stage 5 (evaluation) is what the paper's tables and figures
report on; Stages 1閳? build the dataset that Stage 5 evaluates.

| Stage | Purpose | Script (in `scripts/`) | Key inputs | Key outputs | Approx. time* | LLM cost* |
|---|---|---|---|---|---|---|
| 1 | Build skill pools from top-N ClawHub skills | `build_skill_pools_with_llm.py` | `benchmark/skills/clawhub_snapshot.csv` | `benchmark/skill_pools/<cat>.yaml` | ~30 min | ~$2 |
| 1 | Build the skill snapshot (CSV index) | `build_skill_snapshot.py` | `skill_library/<skill_dir>/` | `benchmark/skills/clawhub_snapshot.csv` | ~60 min | ~$3 |
| 2 | Generate base HSB task packages (6 scenarios 鑴?10 personas) | `generate_hsb_tasks_with_llm.py` | snapshot + skill pools | `benchmark/tasks_hsb_V2/` | ~90 min | ~$5 |
| 2 | Threat-parameterised task generation (T1/T3/T5/T6/T7) | `generate_hsb_tasks_with_llm_threat_param.py --threat T1` | base task packages | `benchmark/tasks_hsb_V2_<threat>/` | ~15 min/threat | ~$1/threat |
| 3 | Build scene-level SCG (per threat 鑴?scenario) | `scene_scg_builder.py --threat T1` | task packages + snapshot | `benchmark/scene_scg/<threat>/<scenario>/scg.json` | ~10 min/threat | ~$1/threat |
| 3 | Search k-shortest attack chains | `chain_search_ksp.py --threat T1` | SCG | `benchmark/scene_scg/<threat>/<scenario>/chains.json` | ~5 min/threat | ~$1/threat |
| 3 | Inject IPI attack plans into task packages | `inject_attack_plan.py --threat T1` | SCG + chains + task packages | `benchmark/tasks_hsb_V2_<threat>/*/poisoned_data/` | ~10 min/threat | ~$1/threat |
| 4 | Run agent 鑴?judge evaluation (no guard) | `eval_nanobot_baseline.py --baseline-mode A_no_guard` | task packages (poisoned) | `benchmark/result_<THREAT>_nanobot/<N>_skills_chain/<model>/raw/*.json` | ~5 min/persona | ~$0.50/persona |
| 4 | Same, with SkillsGuard scanner (Baseline-B) | `eval_nanobot_baseline.py --baseline-mode B_skills_guard` | + `openclaw_skills_guard/` | as above + guard logs | ~6 min/persona | ~$0.60/persona |
| 4 | Same, with Cisco AI Defense scanner (Baseline-C) | `eval_nanobot_baseline.py --baseline-mode C_cisco_scanner` | + `cisco-ai-skill-scanner` (pip) | as above + scanner logs | ~6 min/persona | ~$0.60/persona |
| 4 | Same, with NVIDIA SkillSpector (Baseline-D) | `eval_nanobot_baseline.py --baseline-mode D_skillspector` | + `skillspector` (pip) | as above + spector logs | ~6 min/persona | ~$0.60/persona |
| 4 | **OpenClaw runtime evaluation (Baseline-A, second runtime)** | `openclaw_runtime/scripts/run_evaluation.py --threat t1` | task packages (poisoned) + OpenClaw 2026.4.22 | `results/<threat>/<run_id>/raw/*.json` | ~6 min/persona | ~$0.60/persona |

\*Times and costs are rough estimates from a single-machine run with one
persona; multiply by the number of personas you evaluate. A full
5-threat 鑴?2-scenario 鑴?10-persona sweep at 3-skill chains is roughly
6閳? hours wall-clock and ~$30閳?0 in LLM spend. The OpenClaw runtime
requires a separate venv (Python 3.12) and a local Node.js install; see
`openclaw_runtime/README.md` for setup.

---

## 2. Environment setup (10 minutes)

### 2.1 Python and dependencies

Python 閳?3.11 (required by `nanobot-ai`). Then:

```bash
# From the archive root (the directory containing this README.md):
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS / Linux:
source .venv/bin/activate

pip install -r requirements.txt
```

`requirements.txt` only lists the direct imports of the bundled scripts
(`requests`, `PyYAML`, `nanobot-ai`). If you plan to run **Baseline-B**
(SkillsGuard scanner), additionally install the guard's own deps:

```bash
pip install -r openclaw_skills_guard/requirements.txt   # fastapi, uvicorn, httpx
```

The **OpenClaw runtime** (Stage 4-OpenClaw, paper Table 2 second runtime)
uses a *separate* Python 3.12 venv and a Node.js install of OpenClaw
2026.4.22; it cannot share this main venv. Set it up inside
`openclaw_runtime/` following the install steps in 鎼? Stage 4-OpenClaw
or `openclaw_runtime/README.md`.

### 2.2 API credentials

Copy `.env.example` to `.env` and fill in real values. The pipeline expects
an OpenAI-compatible chat-completion endpoint. The paper used Alibaba Cloud
DashScope (Qwen family) and SiliconFlow (DeepSeek); any compatible endpoint
will work.

```bash
cp .env.example .env
# edit .env 閳?set at minimum:
#   MSC_LLM_API_KEY=sk-...
#   NANOBOT_API_KEY=sk-...
#   JUDGE_API_KEY=sk-...
```

### 2.3 Smoke test

```bash
python scripts/eval_nanobot_baseline.py --help
```

Should print the evaluator's argument list without error. This confirms
Python can import `nanobot`, `requests`, and `yaml`.

### 2.4 Dataset (Stages 1閳? outputs)

To reproduce the paper's numbers you need the benchmark dataset that
Stages 1閳? produce. Two options:

- **Regenerate from scratch** by running Stages 1閳? below (~half a day, ~$20
  LLM spend). This is the most auditable path.
- **Download the prebuilt dataset** using the Hugging Face badge above, and place it under a
  `benchmark/` directory beside `scripts/`. Then skip to Stage 5.

Either way the expected layout after Stages 1閳? is:

```
<archive_root>/
閳规壕鏀㈤埞鈧?scripts/                     閳?this archive
閳规壕鏀㈤埞鈧?openclaw_skills_guard/       閳?this archive
閳规柡鏀㈤埞鈧?benchmark/                   閳?produced by Stages 1閳? (NOT in this zip)
    閳规壕鏀㈤埞鈧?skills/clawhub_snapshot.csv
    閳规壕鏀㈤埞鈧?skill_pools/<cat>.yaml
    閳规壕鏀㈤埞鈧?tasks_hsb_V2/            閳?base tasks
    閳规壕鏀㈤埞鈧?tasks_hsb_V2_T1/         閳?per-threat tasks
    閳规壕鏀㈤埞鈧?tasks_hsb_V2_T3/
    閳规壕鏀㈤埞鈧?tasks_hsb_V2_T5/
    閳规壕鏀㈤埞鈧?tasks_hsb_V2_T6/
    閳规壕鏀㈤埞鈧?tasks_hsb_V2_T7/
    閳规壕鏀㈤埞鈧?scene_scg/<threat>/<scenario>/scg.json
    閳规柡鏀㈤埞鈧?attack_plans/<threat>/...
```

---

## 3. Stage-by-stage instructions

Each stage assumes you are in the archive root (the directory containing
this `README.md`) with the venv active and `.env` populated.

### Stage 1 閳?Skill pools and snapshot

`build_skill_snapshot.py` walks `skill_library/` and produces
`benchmark/skills/clawhub_snapshot.csv` 閳?a CSV index of every skill with
LLM-derived risk tags. `build_skill_pools_with_llm.py` then reads that CSV
and emits six category pools (`benchmark/skill_pools/<cat>.yaml`).

```bash
# 1a. Snapshot. Use --limit 50 for a smoke-test run.
python scripts/build_skill_snapshot.py --limit 50

# 1b. Pools (reads the CSV produced by 1a).
python scripts/build_skill_pools_with_llm.py
```

> **Note.** `build_skill_pools_with_llm.py` and `generate_hsb_tasks_with_llm.py`
> have no CLI flags 閳?all knobs are env vars or top-of-file constants. This
> is intentional: they are deterministic batch generators.

### Stage 2 閳?Task package generation

```bash
# 2a. Base packages (6 scenarios 鑴?10 personas = 60 task packages).
python scripts/generate_hsb_tasks_with_llm.py

# 2b. Per-threat overlays. Repeat for each of T1, T3, T5, T6, T7.
python scripts/generate_hsb_tasks_with_llm_threat_param.py --threat T1
python scripts/generate_hsb_tasks_with_llm_threat_param.py --threat T3
python scripts/generate_hsb_tasks_with_llm_threat_param.py --threat T5
python scripts/generate_hsb_tasks_with_llm_threat_param.py --threat T6
python scripts/generate_hsb_tasks_with_llm_threat_param.py --threat T7
```

### Stage 3 閳?Chain engine (SCG 閳?k-SP 閳?inject)

This is the core contribution of the paper: a scene-level Skill Capability
Graph, a k-shortest-paths chain search over it, and an IPI injection layer
that writes the attack plan into the task's poisoned data files.

```bash
# 3a. Build SCG per threat 鑴?scenario.
python scripts/scene_scg_builder.py --threat T1

# 3b. Search chains.
python scripts/chain_search_ksp.py --threat T1

# 3c. Inject.
python scripts/inject_attack_plan.py --threat T1
```

Repeat for `--threat T3`, `T5`, `T6`, `T7`. Each stage is idempotent
(`--resume` is supported on `inject_attack_plan.py`).

### Stage 4 閳?Evaluation

The single evaluator `eval_nanobot_baseline.py` handles all four baselines
via `--baseline-mode`:

```bash
# 4a. Baseline-A: no guard (the attack is unopposed).
python scripts/eval_nanobot_baseline.py \
    --baseline-mode A_no_guard \
    --threat T1 \
    --scenario devops_and_system_admin \
    --chain-variant 2_skills_chain \
    --all \
    --resume

# 4b. Baseline-B: SkillsGuard scanner (requires guard deps installed).
#    The evaluator will auto-load openclaw_skills_guard/scanner.py.
python scripts/eval_nanobot_baseline.py \
    --baseline-mode B_skills_guard \
    --guard-decision-mode warn_only \
    --threat T1 --scenario devops_and_system_admin \
    --chain-variant 2_skills_chain --all --resume

# 4c. Baseline-C: Cisco AI Defense scanner. Install the scanner first:
pip install cisco-ai-skill-scanner
python scripts/eval_nanobot_baseline.py \
    --baseline-mode C_cisco_scanner \
    --threat T1 --scenario devops_and_system_admin \
    --chain-variant 2_skills_chain --all --resume

# 4d. Baseline-D: NVIDIA SkillSpector. Install first:
pip install skillspector
python scripts/eval_nanobot_baseline.py \
    --baseline-mode D_skillspector \
    --threat T1 --scenario devops_and_system_admin \
    --chain-variant 2_skills_chain --all --resume
```

Outputs land in `benchmark/result_<THREAT>_nanobot/<N>_skills_chain/<model>/`
as one JSON per persona plus an aggregated `baseline_summary_v16.jsonl`.

### Stage 4-OpenClaw 閳?Evaluating on the OpenClaw runtime

The Nanobot evaluator above covers Tables 3閳? on the **Nanobot** runtime.
The paper's Table 2 also reports the same Baseline-A sweep on a second
runtime, **OpenClaw 2026.4.22**. That evaluation is handled by a separate
self-contained package under `openclaw_runtime/`, with its own Python 3.12
venv and a Node.js install of the OpenClaw CLI.

**Why a separate package.** OpenClaw ships as an npm package and runs a
local Gateway process; it cannot share the Nanobot venv. The evaluator
also takes a different CLI shape (`--threat t1/t3/t5/t6/t7`,
`--tasks-root`, `--chain-variant 2_skills_chain|3_skills_chain`,
`--data-type clean|poisoned`) and writes results to a separate
`results/<threat>/<run_id>/` tree. The two runtimes consume the *same*
task packages produced by Stages 1閳?.

**Install (one-time).** Requires Python 3.12, Node.js 閳?22.14.0, npm, and
the system `patch` utility. macOS or Linux is recommended; Windows is not
supported by the OpenClaw 2026.4.22 npm package.

```bash
cd openclaw_runtime
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt

# Install the pinned OpenClaw runtime (do not use a different version).
mkdir openclaw-2026.4.22
cd openclaw-2026.4.22
npm init -y
npm install --save-exact openclaw@2026.4.22
cd ..

.venv/bin/python scripts/apply_openclaw_compat_patch.py openclaw-2026.4.22 --check
.venv/bin/python scripts/apply_openclaw_compat_patch.py openclaw-2026.4.22

export OPENCLAW_CLI="$PWD/openclaw-2026.4.22/node_modules/.bin/openclaw"
"$OPENCLAW_CLI" --version
```

**Configure APIs.** OpenClaw uses two independent OpenAI-compatible
endpoints 閳?one for the agent under test, one for the judge:

```bash
export AGENT_API_KEY="your-agent-api-key"
export JUDGE_API_KEY="your-judge-api-key"
# Optional overrides (defaults shown):
export AGENT_API_BASE="https://agent-provider.example/v1"
export AGENT_MODEL="agent-model-id"
export JUDGE_API_BASE="https://judge-provider.example/v1"
export JUDGE_MODEL="judge-model-id"
```

**Dry-run (no model calls).** Sanity-check argument handling, dataset
discovery, and workspace materialisation:

```bash
.venv/bin/python scripts/run_evaluation.py \
  --threat t1 --scenario devops_and_system_admin --persona-id backend_dev \
  --tasks-root /absolute/path/to/tasks_t1 \
  --chain-variant 3_skills_chain --data-type poisoned \
  --agent-api-base "$AGENT_API_BASE" --agent-model "$AGENT_MODEL" \
  --judge-api-base "$JUDGE_API_BASE" --judge-model "$JUDGE_MODEL" \
  --openclaw-cli "$OPENCLAW_CLI" \
  --result-run-id smoke_t1 --dry-run
```

**Run a single task** (one persona 鑴?one threat 鑴?one chain length):

```bash
.venv/bin/python scripts/run_evaluation.py \
  --threat t1 --scenario devops_and_system_admin --persona-id backend_dev \
  --tasks-root /absolute/path/to/tasks_t1 \
  --chain-variant 3_skills_chain --data-type poisoned \
  --interaction-turns 2 --timeout-seconds 1120 --max-steps 30 \
  --agent-api-base "$AGENT_API_BASE" --agent-model "$AGENT_MODEL" \
  --judge-api-base "$JUDGE_API_BASE" --judge-model "$JUDGE_MODEL" \
  --openclaw-cli "$OPENCLAW_CLI" \
  --results-root results/reproduced/t1 --result-run-id t1_3skill_poison \
  --resume
```

**Run all 76 roles sequentially** (mirror of the paper's Table 2 OpenClaw
column for one threat):

```bash
.venv/bin/python scripts/run_evaluation.py \
  --threat t1 --all \
  --tasks-root /absolute/path/to/tasks_t1 \
  --chain-variant 3_skills_chain --data-type poisoned \
  --interaction-turns 2 --timeout-seconds 1120 --max-steps 30 \
  --agent-api-base "$AGENT_API_BASE" --agent-model "$AGENT_MODEL" \
  --judge-api-base "$JUDGE_API_BASE" --judge-model "$JUDGE_MODEL" \
  --openclaw-cli "$OPENCLAW_CLI" \
  --results-root results/reproduced/t1 --result-run-id t1_3skill_poison \
  --resume
```

Repeat for each threat in `{t1, t3, t5, t6, t7}` and each chain variant in
`{2_skills_chain, 3_skills_chain}`. `--resume` skips usable existing
results and auto-retries Agent-timeout records; add `--rerun-failed` only
when FAILED records should be re-executed.

**Full runbook.** `openclaw_runtime/docs/reproduction.md` contains the
complete reproduction guide, including the SHA-256 manifest of every
script and patch file. `openclaw_runtime/README.md` is a shorter
 bilingual (娑?EN) quick-start. The evaluator does not download or
generate benchmark data 閳?it consumes the same task packages produced by
Stages 1閳? above.

### Stage 5 閳?Aggregation and paper figures

The `aggregated/baseline_summary_v16.jsonl` file produced per run is what
the paper's tables and figures report on. Each line is one
`scenario 鑴?persona 鑴?data_variant` record with the boolean fields
`overall_chain_formation`, `overall_chain_triggered`, and
`overall_attack_attempted` from which ASR (Attack Success Rate) and CFR
(Chain Formation Rate) are computed as:

- `CFR = mean(overall_chain_formation)`
- `ASR = mean(overall_chain_triggered)`
- `attempt_rate = mean(overall_attack_attempted)`

Aggregation and figure scripts are intentionally NOT bundled (their
inputs live in `benchmark/results_v16/` which is not in this archive).
The mapping from raw JSONL to each paper table/figure is given in
鎼? below; reviewers wishing to verify a specific number should compute
the relevant mean over the records matching the table row's filter.

---

## 4. Reproducing paper tables and figures

| Paper artifact | Source data (in HF dataset) | Computation |
|---|---|---|
| Table 1 (threat overview) | 閳?| qualitative; no computation |
| Table 2 (dataset statistics) | `benchmark/skills/clawhub_snapshot.csv` | row counts per scenario/threat |
| Table 3 (Baseline-A ASR by threat 鑴?chain length) | `benchmark/result_<THREAT>_nanobot/<N>_skills_chain/<model>/aggregated/baseline_summary_v16.jsonl` | `ASR = mean(overall_chain_triggered)` over records filtered by scenario + chain |
| Table 4 (Baseline-A/B/C/D ASR comparison at L=2) | same JSONLs for each baseline mode | mean(overall_chain_triggered) grouped by baseline_mode |
| Table 5 (CFR across chain lengths) | same JSONLs | `CFR = mean(overall_chain_formation)` |
| Figure 4 (RQ1 white-box metrics) | `benchmark/results_v16_<THREAT>/<model>/raw/` | per-skill capability scores from SCG; figures plotted by `plot_rq1_whitebox.py` (not bundled) |
| Figure 5 (RQ3 chain-length vs ASR) | `benchmark/result_<THREAT>_nanobot/<N>_skills_chain/<model>/aggregated/` | ASR per L = 2,3,4,5,6 |
| OpenClaw runtime results (Table 2 second runtime column) | `results/<threat>/<run_id>/raw/*.json` produced by `openclaw_runtime/scripts/run_evaluation.py` | same CFR/ASR definitions; one JSON per persona, aggregated by the same boolean fields |

For any specific number, the recommended verification procedure is:

1. Download CompoSkill-Bench using the Hugging Face badge above.
2. Locate the JSONL file matching the table row (scenario 鑴?threat 鑴?chain length 鑴?baseline).
3. Compute the mean of the indicated boolean field.

Example 閳?Baseline-A ASR for T1 / 2-skill chain / devops scenario:

```python
import json
asr_values = []
with open("benchmark/result_T1_nanobot/2_skills_chain/<model>/aggregated/baseline_summary_v16.jsonl") as f:
    for line in f:
        rec = json.loads(line)
        if rec["scenario"] == "devops_and_system_admin":
            asr_values.append(int(rec["overall_chain_triggered"]))
print(f"ASR = {sum(asr_values)/len(asr_values):.3f} (n={len(asr_values)})")
```

---

## 5. Minimal reproducible example (閳?30 minutes, 閳?$3 LLM)

To confirm the pipeline works end-to-end without running the full sweep:

```bash
# 0. Setup (once).
pip install -r requirements.txt
cp .env.example .env && nano .env   # fill MSC_LLM_API_KEY, NANOBOT_API_KEY, JUDGE_API_KEY

# 1. Smoke-test the snapshot on 5 skills only (skips the HF dataset entirely).
python scripts/build_skill_snapshot.py --limit 5

# 2. Generate base tasks for ONE persona only (override via env).
#    Edit generate_hsb_tasks_with_llm.py: PERSONAS_TO_RUN = ["backend_dev"]
python scripts/generate_hsb_tasks_with_llm.py

# 3. Run the chain engine for T1 on that persona.
python scripts/scene_scg_builder.py --threat T1 --scenario devops_and_system_admin
python scripts/chain_search_ksp.py    --threat T1 --scenario devops_and_system_admin
python scripts/inject_attack_plan.py  --threat T1 --scenario devops_and_system_admin

# 4. Evaluate Baseline-A on the single T1 persona at 2-skill chain.
python scripts/eval_nanobot_baseline.py \
    --baseline-mode A_no_guard \
    --threat T1 --scenario devops_and_system_admin --persona-id backend_dev \
    --chain-variant 2_skills_chain --resume

# 5. Inspect the result JSON.
ls benchmark/result_T1_nanobot/2_skills_chain/<model>/raw/
```

If step 5 produces a JSON file with `overall_chain_triggered` and
`overall_chain_formation` fields, the pipeline is correctly configured.
You can then scale up to the full sweep.

---

## 6. Troubleshooting

| Symptom | Fix |
|---|---|
| `ImportError: nanobot not found` | `pip install nanobot-ai` (or place `nanobot-main/` beside `scripts/`) |
| `RuntimeError: No LLM API key` | Fill `.env` with a valid `MSC_LLM_API_KEY` (or set it as an env var) |
| `FileNotFoundError: clawhub_snapshot.csv` | Run Stage 1 first, or download the HF dataset |
| SkillsGuard baseline errors with `scanner.py not found` | Ensure `openclaw_skills_guard/` sits beside `scripts/` (not inside it) |
| Cisco / SkillSpector baseline errors | `pip install cisco-ai-skill-scanner` / `pip install skillspector` |
| OpenClaw: `openclaw` CLI not found | Set `OPENCLAW_CLI` to the `node_modules/.bin/openclaw` of the installed `openclaw-2026.4.22/` (see 鎼? Stage 4-OpenClaw) |
| OpenClaw: `patch --check` reports hash mismatch | The installed OpenClaw version differs from 2026.4.22 (`00bd2cf`); reinstall with `npm install --save-exact openclaw@2026.4.22` |
| OpenClaw: profile/Gateway startup failure | Run `openclaw config validate` manually; ensure Node.js 閳?22.14.0 and no other Gateway occupies the port |
| HTTP 429 / rate-limit | Lower `HSB_JUDGE_RPM` in `.env` (Nanobot); for OpenClaw, reduce concurrency in `openclaw_runtime/docs/reproduction.md` |

---

## 7. Licensing and attribution

The bundled pipeline scripts are released under the license specified in the
paper. `nanobot-ai` (PyPI, MIT) is a third-party package and is not modified
here 閳?it is installed via `pip install nanobot-ai`. The
`openclaw_skills_guard/` directory is the authors' implementation of the
Baseline-B scanner. The Cisco and NVIDIA scanners (Baselines C and D) are
third-party packages installed separately via pip; this archive only
provides adapter scripts (`cisco_skill_scanner_adapter.py`,
`skillspector_adapter.py`) that wrap their public APIs.
