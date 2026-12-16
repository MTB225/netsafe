# NIDS + NIPS

A CICIDS2017-based network intrusion detection project. It cleans and preprocesses
the dataset, trains and evaluates multiclass intrusion-detection models, and
exports a calibrated model and preprocessing artifacts for downstream use.

The training code produces predictions and deployment artifacts. Separate
packages serve the exported model over HTTP, capture live traffic, and run an
inline prevention system (NIPS) on Windows; see "Serving and prevention" below.

## Project layout

```text
.
|-- documentation etc/          # Proposal, notes, run logs (not in git)
|-- input/                      # Extracted dataset CSV files (not in git)
|-- output/                     # Preprocessing output (not in git, regenerate)
|   |-- interim/                # Raw feature matrix and metadata
|   |-- logs/                   # Cleaning and feature audit reports
|   `-- processed/              # Train/validation/test arrays by port mode
|-- preprocess_nids.py          # Dataset cleaning and preprocessing
|-- train/                      # Model training, evaluation, and export (package)
|-- runs/                       # Experiment results and exported model artifacts
|   |-- strategies/             # Fixed-split comparison: 8 MLP strategies + RF/LightGBM, 3 seeds
|   |-- cv/                     # 5-fold CV of the chosen strategy (s0)
|   `-- final/export/           # Deployed model: ONNX, weights, pipeline, configs
|-- viz/                        # Builds neuron_viz.html, an offline MLP viewer
|-- serve/                      # FastAPI inference service for the exported model
|-- backend/                    # NetSafe backend: capture, scoring, store, local API
|-- nips/                       # Rule + MLP prevention engine (WinDivert runner)
|-- frontend/                   # NetSafe desktop UI (PySide6)
|-- packaging/                  # Builds NetSafe.exe and its installer
|-- loopback tests/             # Single-machine DoS demo (target + traffic generator)
|-- run_netsafe.bat             # Runs NetSafe from source (asks for administrator rights)
`-- requirements.txt
```

Run everything from the project root, so that `backend`, `nips`, `serve` and
`train` import as packages. The model is read from `runs\final\export`; set
`NIDS_EXPORT_DIR` to use a different export.

## Requirements

- Python 3.10 or newer
- The packages listed in `requirements.txt`
- Enough disk space and memory for the CICIDS2017 CSV files and generated
  intermediate data

Create and activate a virtual environment, then install dependencies:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

LightGBM, ONNX, and ONNX Runtime are optional. LightGBM is used for an optional
tree-model baseline; the export code can skip ONNX export if its dependencies
are unavailable.

## Prepare the dataset

The project uses CICIDS2017, downloaded from Kaggle:
[Network Intrusion Dataset](https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset).

1. Download the dataset and extract it into `input/`.
2. Make sure the CICIDS2017 `.csv` files are directly inside `input/` (not only
   inside a nested folder). The preprocessing script reads CSV files from that
   directory.
3. Ensure the `output/` directory exists.

The expected layout is:

```text
input/
|-- Monday-WorkingHours.pcap_ISCX.csv
|-- Tuesday-WorkingHours.pcap_ISCX.csv
`-- ...
output/
```

Do not pass the ZIP file itself to the preprocessing script; extract it first.

## Preprocess

Run commands from the repository root:

```powershell
python preprocess_nids.py --input input --output output --port-modes raw
```

To prepare all supported destination-port feature variants:

```powershell
python preprocess_nids.py --input input --output output --port-modes raw binned drop
```

The preprocessing step audits and cleans the CSV data, creates a Monday benign
holdout and train/validation/test splits, fits preprocessing only on training
data, and writes reports under `output/logs/`. The `raw`, `binned`, and `drop`
modes respectively keep the destination port as-is, convert it into port
categories, or remove it.

## Train and evaluate

The modules in `train/` implement the model training, calibration, evaluation,
baselines, and export workflow. Run the experiment driver as a module from the
repository root. For example, run repeated stratified cross-validation for the
default strategy:

```powershell
python -m train.run_ablation --stage cv --strategies s0 --seeds 0
```

Other useful stages include:

```powershell
# Compare training strategies on the fixed split
python -m train.run_ablation --stage strategies --strategies s0 s1 s2 --seeds 0 1 2

# Compare destination-port feature modes
python -m train.run_ablation --stage ports --strategy s0 --port-modes raw binned drop --seeds 0

# Train and export a final model (this is how runs/final was produced)
python -m train.run_ablation --stage final --strategy s0 --epochs 50 --seeds 0
```

Available training strategies are `s0`, `s1`, `s2`, `s3`, `s4a`, `s4b`, `s5`,
and `s6` (experimental). Use `python -m train.run_ablation --help` to see all
options, including baseline models, device selection, and evaluation settings.
Training can take a substantial amount of time, especially for multi-seed or
cross-validation runs.

## Results and exports

By default, the experiment driver writes stage results under `runs/`, for
example:

- `runs/cv/` — cross-validation summaries and per-fold evaluation reports
- `runs/strategies/` and `runs/ports/` — fixed-split comparisons
- `runs/final/` — final-model metadata and deployment artifacts

Final exports can include model weights, an ONNX model, a fitted preprocessing
pipeline, a JSON preprocessing specification, deployment configuration, and
checksums. The deployment configuration records temperature calibration and
a rejection threshold. A downstream application must apply preprocessing,
calibration, and rejection consistently before taking any response action.

## Results so far

Fixed split (`runs/strategies/summary.csv`, mean of 3 seeds, raw port mode):

| Model | Macro-F1 (ex. tiny classes) | False-alarm rate | Monday false-alarm rate |
|---|---|---|---|
| MLP s0 (plain cross-entropy) | 0.861 | 0.10% | 0.05% |
| MLP s4a (focal loss) | 0.858 | 0.16% | 0.12% |
| MLP s6 (oversampling) | 0.844 | 0.31% | 0.40% |
| MLP s1 (class weights) | 0.835 | 0.39% | 0.59% |
| Random forest | 0.903 | 0.28% | 0.18% |
| LightGBM | 0.915 | 0.13% | 0.04% |

s0 was the best MLP strategy, so it was carried forward to CV and the final
model. The tree models score higher; they are kept as baselines because the
project's subject is the MLP.

Cross-validation (`runs/cv/`, s0, 5 folds): macro-F1 0.854 excluding tiny
classes (95% CI 0.851 to 0.856) and 0.776 including them; detection rate
99.5%; false-alarm rate 0.11%; Monday false-alarm rate 0.08%. The weakest
classes by average precision are Web Attack - SQL Injection (0.12) and
Web Attack - XSS (0.33).

Final model (`runs/final/`): s0, 50 epochs, seed 0, temperature 1.01,
rejection threshold 0.999. Monday false-alarm rate 0.04%, with 3.2% of Monday
flows rejected as uncertain. Report the CV figures, not this model's
validation score, as the performance estimate.

### Scope of the CV run

This is a university project with limited compute time, so CV was
deliberately scoped:

- Only the best strategy from the fixed-split comparison (s0) and a single
  seed were cross-validated, with one repeat.
- Training uses early stopping (patience 10 on validation macro-F1), so folds
  stop once improvements become minimal; the median best epoch was 41.
- The `ports` and `loco` stages were not run.

## Serving and prevention

- `serve/`: `uvicorn serve.app:app --host 127.0.0.1 --port 8000` loads `runs/final/export` (or `NIDS_EXPORT_DIR`) with ONNX Runtime
  and serves predictions.
- `backend/`: `python -m backend` starts the NetSafe backend
  on 127.0.0.1:8765 with token auth. It captures traffic with scapy or
  WinDivert, scores flows with the exported model, and stores events under
  `%APPDATA%\NetSafe`. Mode `monitor` only logs; `enforce` drops packets and
  needs administrator rights.
- `nips/`: `python -m nips.run --mode monitor --allow <router IP>` (Administrator
  terminal) runs the rule and ML engine inline with
  WinDivert. It fails open if it stops.
- `viz/`: `python -m viz.neuron_viz --export runs/final/export --interim
  output/interim --out neuron_viz.html` builds the offline neuron viewer.
- `frontend/`: `python frontend\main.py` (or double-click `run_netsafe.bat`)
  opens the NetSafe desktop app. It starts the backend if it is not running,
  and shows live packets, threats, statistics and the MLP's neuron activations
  for each scored flow (Visualisation tab).

## Evaluation notes

The dataset does not provide usable flow IDs or timestamps for grouped or
temporal splitting. Attack records may come from only a small number of
sessions, so random-split and cross-validation scores can be optimistic.
Interpret per-class metrics carefully, especially for rare attacks, and review
the Monday benign-holdout false-alarm rate alongside aggregate metrics.