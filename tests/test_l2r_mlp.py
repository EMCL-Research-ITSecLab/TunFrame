import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd
import torch

from detection.detectors.L2RMLP.artifact import load_bundle, save_bundle
from detection.detectors.L2RMLP.model import L2RMLP
from detection.detectors.L2RMLP.preprocessing import TabularPreprocessor
from detection.detectors.L2RMLP.runtime_features import RuntimeFeatureExtractor
from detection.detectors.L2RMLP.train import (
    build_multilabel_targets,
    candidate_feature_columns,
    load_dataset,
)


class L2RMLPTests(unittest.TestCase):
    def test_multilabel_targets_use_all_zero_for_benign_rows(self):
        frame = pd.DataFrame(
            {
                "service": ["ftp", "smtp", "http", "ssh", "dns"],
                "label": [1, 1, 0, 1, 1],
                "value": [1, 2, 3, 4, 5],
            }
        )
        curated, targets = build_multilabel_targets(
            frame,
            "service",
            "label",
            ["ftp", "smtp", "http", "ssh"],
        )
        self.assertEqual(len(curated), 4)
        np.testing.assert_array_equal(
            targets,
            np.asarray(
                [
                    [1, 0, 0, 0],
                    [0, 1, 0, 0],
                    [0, 0, 0, 0],
                    [0, 0, 0, 1],
                ],
                dtype=np.float32,
            ),
        )

    def test_preprocessor_handles_unknown_categories(self):
        training = pd.DataFrame(
            {
                "proto": ["udp", "tcp"],
                "sbytes": [10.0, 20.0],
            }
        )
        preprocessor = TabularPreprocessor(["proto", "sbytes"])
        transformed = preprocessor.fit_transform(training)
        unknown = preprocessor.transform(
            pd.DataFrame([{"proto": "sctp", "sbytes": 15.0}])
        )
        self.assertEqual(transformed.shape, (2, 2))
        self.assertEqual(unknown.shape, (1, 2))
        self.assertEqual(unknown.dtype, np.float32)

    def test_pickle_bundle_round_trip_preserves_predictions(self):
        preprocessor = TabularPreprocessor(["spkts", "sbytes"])
        frame = pd.DataFrame(
            {
                "spkts": [1.0, 2.0],
                "sbytes": [10.0, 20.0],
            }
        )
        inputs = preprocessor.fit_transform(frame)
        torch.manual_seed(4)
        model = L2RMLP(input_dim=2, output_dim=4)
        model.eval()
        with torch.no_grad():
            expected = model.predict_proba(torch.from_numpy(inputs)).numpy()

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "model.pkl"
            save_bundle(
                path,
                model,
                preprocessor,
                ["spkts", "sbytes"],
                ["ftp", "smtp", "http", "ssh"],
                0.5,
                {},
                {},
            )
            loaded, bundle = load_bundle(path)
            with torch.no_grad():
                actual = loaded.predict_proba(torch.from_numpy(inputs)).numpy()

        np.testing.assert_allclose(actual, expected)
        self.assertEqual(bundle["selected_features"], ["spkts", "sbytes"])

    def test_l2_penalty_only_uses_hidden_weight_matrices(self):
        model = L2RMLP(input_dim=2, output_dim=4)
        expected = (
            model.network[0].weight.square().sum()
            + model.network[2].weight.square().sum()
        )
        self.assertTrue(torch.equal(model.hidden_weight_l2(), expected))

    def test_runtime_features_reset_domain_state(self):
        extractor = RuntimeFeatureExtractor(
            ["spkts", "sbytes", "dur", "rate", "qname_length"]
        )
        event = {
            "dns": {
                "qname": "payload.example.com",
                "length": 100,
                "flags": {"qr": False},
            },
            "dnstap": {
                "timestamp-rfc3339ns": "2026-09-29T10:00:00Z",
            },
        }
        values = extractor.extract("example.com", event)
        self.assertEqual(values["spkts"], 1)
        self.assertEqual(values["sbytes"], 100)
        self.assertEqual(values["qname_length"], len("payload.example.com"))
        extractor.reset()
        self.assertFalse(extractor.states)

    def test_raw_only_fields_are_not_rfe_candidates(self):
        frame = pd.DataFrame(
            {
                "service": ["ftp", "http"],
                "label": [1, 0],
                "sport": [1024, 1025],
                "dsport": [53, 53],
                "stime": [1, 2],
                "ltime": [2, 3],
                "sbytes": [100, 20],
            }
        )
        candidates = candidate_feature_columns(frame, "service", "label")
        self.assertEqual(candidates, ["sbytes"])

    def test_data_path_accepts_a_headered_csv_file(self):
        frame = pd.DataFrame(
            {
                "service": ["ftp", "http"],
                "label": [1, 0],
                "sbytes": [100, 20],
            }
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "training.csv"
            frame.to_csv(path, index=False)
            loaded, sources = load_dataset(path)
        pd.testing.assert_frame_equal(loaded, frame)
        self.assertEqual(sources, [str(path)])


if __name__ == "__main__":
    unittest.main()

