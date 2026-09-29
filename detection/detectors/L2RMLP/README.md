# L2R-MLP detector

PyTorch implementation of the method described in *L2R-MLP: a multilabel
classification scheme for the detection of DNS tunneling*
(DOI 10.1016/j.dsm.2024.10.005).

## Install

~~~bash
pip install -r requirements.txt
pip install -r detectors_requirements.txt
~~~

## Train

Pass either a headered CSV file or a directory containing the UNSW-NB15 CSV
files:

~~~bash
python -m detection.detectors.L2RMLP.train \
  --data-path /absolute/path/to/UNSW-NB15 \
  --output detection/detectors/L2RMLP/model/l2r_mlp.pkl
~~~

Raw UNSW-NB15_1.csv through UNSW-NB15_4.csv do not contain headers. When
using those files, keep UNSW-NB15_features.csv in the same directory. If the
official training and testing partition files are present, the loader prefers
those headered files.

Configuration can instead be provided in YAML:

~~~bash
cp detection/detectors/L2RMLP/training.example.yaml /tmp/l2r-training.yaml
python -m detection.detectors.L2RMLP.train --config /tmp/l2r-training.yaml
~~~

Explicit command-line arguments override YAML values. The --max-rows option is
useful for smoke tests, but should not be used for a final model.

## Runtime

TunFrame discovers L2RMLPDetector automatically. By default it loads
model/l2r_mlp.pkl. Override this without changing application code:

~~~bash
L2R_MLP_MODEL_PATH=/absolute/path/to/model.pkl python3 main.py
~~~

The artifact contains model weights, the exact selected feature order,
categorical encoders, MinMax scaler, output labels, threshold, training
configuration, and metrics. Only load artifacts from trusted sources: pickle
deserialization can execute arbitrary code.

## Paper ambiguities and runtime adaptation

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

