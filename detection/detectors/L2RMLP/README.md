# L2R-MLP detector

PyTorch adaptation of the method described in *L2R-MLP: a multilabel
classification scheme for the detection of DNS tunneling*
(DOI 10.1016/j.dsm.2024.10.005).

The bundled default model is the UNSW-NB15 service-classification benchmark.

## Install

~~~bash
pip install -r requirements.txt
pip install -r detectors_requirements.txt
~~~

## Native model bundle

Share [l2r_mlp.pkl](model/l2r_mlp.pkl) as the retrained UNSW-NB15
service-classification benchmark. It uses TunFrame's
versioned pickle format. The trainer writes bundles through `save_bundle` and
the detector loads them through `load_bundle`, both in [artifact.py](artifact.py).
The file includes weights, the selected features in order, preprocessing,
output labels, threshold, training settings, and holdout metrics.

For offline evaluation, run from the project root and load the bundle with
the existing Python API. Pass unscaled flow features to the saved preprocessor.

~~~python
from detection.detectors.L2RMLP.artifact import load_bundle

model, bundle = load_bundle("detection/detectors/L2RMLP/model/l2r_mlp.pkl")
print(bundle["selected_features"], bundle["output_labels"])
print(bundle["metrics"]["subset_accuracy"])
~~~

Only load trusted pickles because deserialization can execute code. The
default bundle was evaluated as a service classifier. See the benign DNS
alarm check below before using these scores in an alerting workflow.

## Train

Pass a CSV path or a directory of UNSW-NB15 files. Training writes the native
pickle at `--output`, which defaults to `model/l2r_mlp.pkl` in this detector.

~~~bash
python -m detection.detectors.L2RMLP.train \
  --data-path /absolute/path/to/UNSW-NB15 \
  --output detection/detectors/L2RMLP/model/l2r_mlp.pkl
~~~

Keep `UNSW-NB15_features.csv` beside the headerless `UNSW-NB15_1.csv` through
`UNSW-NB15_4.csv`. When given a directory, the loader prefers the headered
training and testing partition files if present. Pass an individual raw CSV
to select a specific shard.

To configure training in YAML, copy the example and set `training.data_path`.

~~~bash
cp detection/detectors/L2RMLP/training.example.yaml /tmp/l2r-training.yaml
python -m detection.detectors.L2RMLP.train --config /tmp/l2r-training.yaml
~~~

Explicit command-line arguments override YAML values. The `--max-rows` option is
useful for smoke tests, but should not be used for a final model.

Training uses the service column as the label for FTP, SMTP, HTTP, and SSH.
A benign HTTP flow and an attack-labeled HTTP flow both get the HTTP label.
Before cleaning, the trainer drops source identifiers, timestamps, protocol
and state fields, and generic intrusion labels from the predictor columns.
It then fits recursive feature elimination and preprocessing on the training
split and trains the L2-regularized MLP.

## Metrics

The exported report names metric definitions explicitly. `subset_accuracy`
requires every output bit to be correct, while `binary_accuracy` is element-wise
correctness averaged over all output bits. Where both positive and all-zero
targets are available, the aggregate detection metrics measure whether any
output is positive. Their meaning follows the chosen target labels. The
trainer also records micro, macro, sample-averaged, per-label, and AUC results.

Each label has one metrics object: `accuracy`, `precision`, `recall`, `f1`, and
`auc` when both target classes are present, alongside counts for interpretation.
Precision is `TP / (TP + FP)`, recall is `TP / (TP + FN)`, and F1 is
`2 * precision * recall / (precision + recall)`. Undefined precision, recall,
and F1 use zero, matching sklearn's `zero_division=0`. There is no separate
paper-equation metrics section.

`--positive-weight auto` optionally weights rare classes based on their
frequency in the training split.

## Reference benchmark results

The reference bundle used the service-classification training procedure.
The recipe retained FTP, SMTP, HTTP, and SSH from the local
`UNSW-NB15_1.csv`. It dropped endpoint addresses and ports, timestamps,
protocol and state fields, and the generic intrusion labels before cleaning.
That produced 106,906 rows for a stratified 80/20 split with seed 42. The MLP
used 100 SGD epochs and a 0.5 threshold. MinMax scaling and feature selection
were fitted on the training split. The CSV comparison reused the saved weights,
scaler, and threshold.

| Data | Rows | Exact-match accuracy | Top-scoring service accuracy | Macro F1 |
| --- | ---: | ---: | ---: | ---: |
| Original training split | 85,524 | 85.27% | 96.42% | 74.22% |
| Original holdout | 21,382 | 85.34% | 96.53% | 74.26% |
| `combined_multiclass.csv`, same cleanup | 177,277 | 86.20% | 96.79% | 74.51% |
| Combined CSV, excluding matching first-shard flows | 70,371 | 87.59% | 97.32% | 74.95% |

Exact match checks all four thresholded outputs. Top-score accuracy uses the
single highest-scoring service. The difference matters for SSH. At 0.5, the
model detected 3 of 2,916 SSH flows in the original holdout and 10 of 23,272 in
the cleaned combined CSV.

The combined CSV is an overlapping evaluation. Normalizing `Stime` to Unix
seconds identified 699,934 records matching the original shard on flow keys
and model features. After excluding those matches, 58,263 of the remaining
70,371 scored rows still shared a scaled input vector with a training row.
The original random holdout also shared 20,140 of 21,382 input vectors with
training. Exact-match accuracy on its 1,242 unseen input vectors was 74.56%.

### Dataset and preprocessing issues

- The combined CSV has 384,168 rows for the four services. Row-wide null
  checks dropped 202,783 rows, and deduplication dropped another 4,108.
  Missing `is_ftp_login` and `ct_ftp_cmd` removed 103,911 HTTP flows with all
  ten required inputs present. Checking the final model inputs alone leaves
  285,296 scoreable rows before deduplication.
- The required `ct_flw_http_mthd` counter was missing in 98,872 four-service
  rows, all at `trans_depth = 0`. Its observed values at depth zero were zero
  for those services. A diagnostic zero fill on the missing rows yielded
  72.59% exact match on that slice. The reported benchmark uses the saved
  model's strict missing-value behavior.
- Among the 177,277 cleaned rows, one was outside the training MinMax bounds.
  Clipping inputs to the training range produced the same scores.
- The CSV supplies service names and general intrusion categories. On the
  186,511 DNS flows labeled benign with all required inputs, 186,507 triggered
  an alarm. The bundle predicts services and is unsuitable for DNS tunnel
  alerting. A tunnel benchmark needs explicit benign and tunneled DNS labels
  and a holdout split by capture.

### Gap to the paper

The paper reports 99.46% accuracy, 13.26 percentage points above the
combined-CSV exact-match score. That subtraction compares different
evaluations. The authors describe about 46,000 curated rows and a DNS-related
filtering step. Reproduction requires the filter or row list, the mapping from
DNS tunnel ground truth to the four service targets, the L2-based Random
Forest importance calculation, and the original evaluation split and metric
definitions. [Author manuscript](https://www.researchgate.net/publication/385795004_L2R-MLP_A_Multilabel_Classification_Scheme_for_the_Detection_of_DNS_Tunneling) ·
[UNSW-NB15 dataset page](https://research.unsw.edu.au/projects/unsw-nb15-dataset)

## Runtime

TunFrame discovers `L2RMLPDetector` automatically. It loads the service
benchmark at `model/l2r_mlp.pkl` by default and treats its positive service
outputs as alarms. The [benign DNS check](#dataset-and-preprocessing-issues)
shows why these alarms are unsuitable for DNS tunnel detection.

Select a different bundle via the model path override.

~~~bash
L2R_MLP_MODEL_PATH=/absolute/path/to/model.pkl python3 main.py
~~~

## Paper ambiguities and runtime adaptation

Algorithm 1 uses a separate sklearn `LabelEncoder` for each categorical
feature, followed by `MinMaxScaler`. Encoders and scaling bounds are fitted on
training rows only and saved in the bundle. The preprocessor rejects unseen
categories and invalid numeric inputs for new models. Training removes null,
blank, nonfinite, and duplicate rows before encoding. Older bundles retain
their saved preprocessing behavior.

Feature selection uses `RFE(RandomForestClassifier(...), step=1)` to refit,
rerank and remove one feature at a time until ten remain by default. It uses
Random Forest impurity importance. L2 regularization applies to the MLP's
hidden weights. The paper's L2-based ranking and random-data generation steps
remain unresolved.

The paper specifies cleaning, label encoding, MinMax normalization, Random
Forest RFE retaining ten features, two 100-neuron ReLU layers, L2
regularization, and four sigmoid outputs. It does not specify the exact ten
features, regularization coefficient, batch size, epochs, split, threshold, or
loss, and it mentions both SGD and Adam. These values are therefore recorded
explicitly in every exported bundle and remain configurable.

UNSW-NB15 contains general network-flow features rather than TunFrame's
per-message DNS schema. The runtime adapter reconstructs byte, packet, timing,
and count features per registered domain. Its dttl value is necessarily an
approximation using DNS answer TTL because DNSCollector does not expose the IP
TTL used by UNSW-NB15. If a selected feature cannot be obtained from the live
event or the documented adapter, that record is skipped rather than silently
substituting an invented value.

