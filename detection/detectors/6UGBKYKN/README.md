# Character LSTM

A reconstruction of the character-level LSTM from
[Tayyeh & Al-Jumaili, SCPE 2024](https://doi.org/10.12694/scpe.v25i6.3316),
trained on the Palau et al. dataset. It sorts a query name into Normal, DGA or
Tunneling, and the framework alarms a registered domain once its Tunneling
score reaches `THRESHOLD` (0.5 in `config.py`). Only the Palau detector is
implemented; the paper's Dataset-1 traffic classifier is not a detector.

Each name is cut to its first subdomain, mapped onto the 64-character
dictionary (`0-9`, `a-z`, `A-Z`, `-`, `_`), padded to 65 characters and
one-hot encoded. The network is LSTM(256), dropout, Dense(256), dropout,
Dense(256), and a three-class softmax.

Training uses the paper's settings — Adam at 1e-3, sparse categorical
cross-entropy, 150 epochs (paper does not state the exact number of epochs, 
so we use EarlyStopping in an attempt to find the best result) at batch 512, EarlyStopping on training accuracy (patience 30, restoring the best weights) 
and checkpoints under `results/checkpoints/`. One-hot batches are encoded on 
the fly instead of materialising the ~36 GB pool matrix.

```bash
python -m detection.detectors.6UGBKYKN.train --preprocess-only   # check the split
python -m detection.detectors.6UGBKYKN.train                    # 150 epochs, batch 512
```
