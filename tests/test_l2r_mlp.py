import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pandas as pd
import torch
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import MinMaxScaler, OrdinalEncoder

from detection.detectors.L2RMLP.artifact import load_bundle, save_bundle
from detection.detectors.L2RMLP.detector import L2RMLPDetector
from detection.detectors.L2RMLP.model import L2RMLP
from detection.detectors.L2RMLP.preprocessing import TabularPreprocessor
from detection.detectors.L2RMLP.runtime_features import RuntimeFeatureExtractor
from detection.detectors.L2RMLP.train import (
    automatic_positive_weights,
    build_multilabel_targets,
    candidate_feature_columns,
    clean_dataset,
    evaluate_model,
    load_dataset,
    normalize_column_names,
    select_features,
    train_from_dataframe,
)


class L2RMLPTests(unittest.TestCase):
    def test_targets_use_service_labels_and_ignore_intrusion_metadata(self):
        frame = pd.DataFrame(
            {
                "service": [" FTP ", "smtp", "http", "http", "dns"],
                "label": [0, 0, "Benign", "Exploits", 1],
                "attack_cat": [None, None, None, "Exploits", "Generic"],
                "sbytes": [10, 20, 30, 40, 50],
            }
        )
        curated, targets = build_multilabel_targets(
            frame,
            "service",
            "label",
            ["ftp", "smtp", "http", "ssh"],
        )
        self.assertEqual(curated["service"].tolist(), ["ftp", "smtp", "http", "http"])
        self.assertEqual(curated.columns.tolist(), ["sbytes", "service"])
        np.testing.assert_array_equal(
            targets,
            np.asarray([[1, 0, 0, 0], [0, 1, 0, 0], [0, 0, 1, 0], [0, 0, 1, 0]], dtype=np.float32),
        )

    def test_service_labels_do_not_merge_other_service_classes(self):
        frame = pd.DataFrame({
            "service": ["ftp", "ftp-data", "https", "http"],
            "sbytes": [10, 20, 30, 40],
        })
        curated, _ = build_multilabel_targets(
            frame, "service", "label", ["ftp", "smtp", "http", "ssh"],
        )
        self.assertEqual(curated["service"].tolist(), ["ftp", "http"])

    def test_cleaning_removes_invalid_null_and_duplicate_rows(self):
        frame = pd.DataFrame({
            "proto": ["udp", "udp", None, "tcp", "tcp", "  "],
            "sbytes": [10.0, 10.0, 20.0, np.inf, -np.inf, 30.0],
        })
        cleaned = clean_dataset(frame)
        pd.testing.assert_frame_equal(cleaned, frame.iloc[[0]].reset_index(drop=True))

    def test_label_encoding_is_per_column_contiguous_and_precedes_scaling(self):
        frame = pd.DataFrame({
            "proto": ["udp", "tcp", "icmp", "udp"],
            "state": ["FIN", "CON", "FIN", "CON"],
            "sbytes": [10.0, 20.0, 30.0, 40.0],
        })
        original = frame.copy(deep=True)
        preprocessor = TabularPreprocessor(list(frame.columns), handle_unknown="error")
        actual = preprocessor.fit_transform(frame)
        self.assertEqual(preprocessor.label_encoders["proto"].classes_.tolist(),
                         ["icmp", "tcp", "udp"])
        self.assertEqual(preprocessor.label_encoders["state"].classes_.tolist(),
                         ["CON", "FIN"])
        np.testing.assert_allclose(actual, [
            [1.0, 1.0, 0.0], [0.5, 0.0, 1 / 3],
            [0.0, 1.0, 2 / 3], [1.0, 0.0, 1.0],
        ])
        reordered = frame.iloc[[3, 0]][["sbytes", "state", "proto"]]
        np.testing.assert_array_equal(preprocessor.transform(reordered), actual[[3, 0]])
        pd.testing.assert_frame_equal(frame, original)

    def test_paper_label_encoder_rejects_unknown_without_refitting(self):
        preprocessor = TabularPreprocessor(["proto"], handle_unknown="error")
        preprocessor.fit(pd.DataFrame({"proto": ["tcp", "udp"]}))
        with self.assertRaisesRegex(ValueError, "unseen labels"):
            preprocessor.transform(pd.DataFrame({"proto": ["sctp"]}))
        self.assertEqual(preprocessor.label_encoders["proto"].classes_.tolist(),
                         ["tcp", "udp"])

    def test_preprocessor_requires_null_training_rows_to_be_cleaned(self):
        with self.assertRaisesRegex(ValueError, "remove null training rows"):
            TabularPreprocessor(["proto"]).fit(pd.DataFrame({"proto": ["udp", None]}))

    def test_default_preprocessing_does_not_impute_invalid_inference_values(self):
        preprocessor = TabularPreprocessor(["sbytes"])
        preprocessor.fit(pd.DataFrame({"sbytes": [10.0, 20.0]}))
        for value in (None, float("inf"), "invalid"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                preprocessor.transform(pd.DataFrame({"sbytes": [value]}))

    def test_legacy_ordinal_preprocessor_remains_usable(self):
        training = pd.DataFrame({"proto": ["udp", "tcp"], "sbytes": [10.0, 20.0]})
        preprocessor = TabularPreprocessor(["proto", "sbytes"])
        preprocessor.categorical_columns = ["proto"]
        preprocessor.numeric_columns = ["sbytes"]
        preprocessor.numeric_medians = {"sbytes": 15.0}
        preprocessor.encoder = OrdinalEncoder(
            handle_unknown="use_encoded_value", unknown_value=-1,
        ).fit(training[["proto"]])
        preprocessor.scaler = MinMaxScaler().fit([[1, 10], [0, 20]])
        # Match the instance state of a pre-change pickled preprocessor.
        del preprocessor.label_encoders
        del preprocessor.handle_unknown
        np.testing.assert_array_equal(preprocessor.transform(training), [[1, 0], [0, 1]])
        unknown = pd.DataFrame({"proto": ["sctp"], "sbytes": [15.0]})
        np.testing.assert_array_equal(preprocessor.transform(unknown), [[-1, 0.5]])
        np.testing.assert_array_equal(
            preprocessor.transform(pd.DataFrame({"proto": ["udp"], "sbytes": [None]})),
            [[1, 0.5]],
        )

    def test_removed_training_settings_fail_before_overwriting_a_model(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "existing.pkl"
            path.write_bytes(b"existing model")
            with patch("detection.detectors.L2RMLP.train.train_network") as train:
                with self.assertRaisesRegex(ValueError, "unknown training settings"):
                    train_from_dataframe(pd.DataFrame(), {
                        "output_path": str(path), "target_mode": "attack_service",
                    })
                train.assert_not_called()
            self.assertEqual(path.read_bytes(), b"existing model")

    def test_detector_loads_legacy_training_metadata(self):
        frame = pd.DataFrame({"sbytes": [10.0, 20.0]})
        preprocessor = TabularPreprocessor(["sbytes"]).fit(frame)
        model = L2RMLP(input_dim=1)
        with torch.no_grad():
            for parameter in model.parameters():
                parameter.zero_()
            model.network[-1].bias.fill_(5.0)
        with tempfile.TemporaryDirectory() as directory:
            path = save_bundle(
                Path(directory) / "paper.pkl", model, preprocessor, ["sbytes"],
                ["ftp", "smtp", "http", "ssh"], 0.5,
                {"target_mode": "paper_service", "implementation_mode": "adapted"}, {},
            )
            with patch("detection.detectors.L2RMLP.detector.model_path", return_value=path):
                detector = L2RMLPDetector()
            self.assertTrue(detector.enabled)
            with patch("detection.detectors.L2RMLP.detector.get_registered_domain",
                       return_value="example.com"):
                detector.detect({"sbytes": 15.0})
            self.assertIn("example.com", detector.alarms)

    def test_rfe_refits_and_removes_the_current_least_important_feature(self):
        fits = []

        class RecordingForest(RandomForestClassifier):
            def fit(self, X, y, **kwargs):
                fitted = super().fit(X, y, **kwargs)
                fits.append((X.copy(), y.copy(), self.feature_importances_.copy()))
                return fitted

        rng = np.random.default_rng(12)
        frame = pd.DataFrame(rng.normal(size=(120, 5)), columns=list("abcde"))
        targets = np.column_stack([frame["b"] > 0, frame["e"] > 0]).astype(np.float32)
        with patch("detection.detectors.L2RMLP.train.RandomForestClassifier", RecordingForest):
            selected = select_features(frame, targets, list(frame.columns), 2, 7, 12)

        self.assertEqual([values.shape[1] for values, _, _ in fits], [5, 4, 3, 2])
        for (before, labels, importance), (after, _, _) in zip(fits, fits[1:]):
            np.testing.assert_array_equal(labels, targets)
            np.testing.assert_array_equal(after, np.delete(before, np.argmin(importance), axis=1))
        self.assertEqual(selected, ["b", "e"])
        preprocessor = TabularPreprocessor(list(frame.columns))
        encoded = preprocessor.fit_transform(frame)
        indices = [frame.columns.get_loc(name) for name in selected]
        np.testing.assert_array_equal(fits[-1][0], encoded[:, indices])

    def test_rfe_rejects_invalid_feature_counts(self):
        frame = pd.DataFrame({"a": [0, 1], "b": [1, 0]})
        targets = np.asarray([[0, 1], [1, 0]])
        for count in (0, 3):
            with self.subTest(count=count), self.assertRaises(ValueError):
                select_features(frame, targets, list(frame.columns), count, 7, 2)

    def test_training_exports_ten_selected_features_and_train_only_preprocessing(self):
        rng = np.random.default_rng(19)
        rows = 160
        services = ["ftp", "smtp", "http", "ssh"]
        frame = pd.DataFrame(
            rng.normal(size=(rows, 12)), columns=[f"feature_{i}" for i in range(12)],
        )
        frame["service"] = [services[i % 4] for i in range(rows)]
        frame["proto"] = ["tcp", "udp"] * (rows // 2)
        frame["label"] = 1
        _, held_out = train_test_split(
            np.arange(rows), test_size=0.2, random_state=42,
            stratify=np.arange(rows) % 4,
        )
        frame["heldout_only"] = 0.0
        frame.loc[held_out[0], "heldout_only"] = 1.0
        with tempfile.TemporaryDirectory() as directory:
            with patch("builtins.print"), self.assertWarnsRegex(UserWarning, "test split"):
                path, _, selected = train_from_dataframe(frame, {
                    "output_path": str(Path(directory) / "l2r_mlp.pkl"),
                    "epochs": 1,
                    "batch_size": 128, "rfe_estimators": 3, "device": "cpu",
                })
            model, bundle = load_bundle(path)
            preprocessor = bundle["preprocessor"]
            self.assertEqual(len(selected), 10)
            self.assertEqual(preprocessor.feature_names, selected)
            self.assertEqual(model.network[0].in_features, 10)
            self.assertEqual(model.network[-1].out_features, 4)
            self.assertEqual(preprocessor.handle_unknown, "error")
            self.assertNotIn("target_mode", bundle["training_config"])
            self.assertNotIn("implementation_mode", bundle["training_config"])
            self.assertEqual(bundle["metadata"]["paper_fidelity"]["status"],
                             "adapted_not_reproduction")
            selection = bundle["metadata"]["feature_selection"]
            self.assertNotIn("proto", selection["candidate_features"])
            self.assertFalse(selection["l2_regularized"])
            self.assertEqual(selection["selected_features"], selected)
            train_frame = frame.drop(index=held_out)
            np.testing.assert_allclose(
                preprocessor.scaler.data_max_,
                preprocessor._encode(train_frame[selected]).max(axis=0),
            )

    def test_legacy_unsw_columns_are_canonicalized(self):
        frame = pd.DataFrame(
            columns=["Smeansz", "Dmeansz", "res_bdy_len", "Sintpkt", "ct_src_ ltm"]
        )
        normalized = normalize_column_names(frame)
        self.assertEqual(
            normalized.columns.tolist(),
            ["smean", "dmean", "response_body_len", "sinpkt", "ct_src_ltm"],
        )

    def test_automatic_positive_weights_use_training_balance(self):
        targets = np.asarray(
            [[1, 0], [0, 1], [0, 0], [0, 0]],
            dtype=np.float32,
        )
        np.testing.assert_array_equal(
            automatic_positive_weights(targets),
            np.asarray([3.0, 3.0], dtype=np.float32),
        )

    def test_preprocessor_handles_unknown_categories(self):
        training = pd.DataFrame(
            {
                "proto": ["udp", "tcp"],
                "sbytes": [10.0, 20.0],
            }
        )
        preprocessor = TabularPreprocessor(
            ["proto", "sbytes"], handle_unknown="use_encoded_value",
        )
        transformed = preprocessor.fit_transform(training)
        unknown = preprocessor.transform(
            pd.DataFrame([{"proto": "sctp", "sbytes": 15.0}])
        )
        self.assertEqual(transformed.shape, (2, 2))
        self.assertEqual(unknown.shape, (1, 2))
        self.assertEqual(unknown.dtype, np.float32)

    def test_metric_definitions_are_not_conflated(self):
        class FixedModel:
            def predict_proba(self, inputs):
                return torch.tensor([[0.9, 0.1], [0.6, 0.1]])

        metrics = evaluate_model(
            FixedModel(),
            np.zeros((2, 1), dtype=np.float32),
            np.asarray([[1, 0], [0, 0]], dtype=np.float32),
            0.5,
            ["ftp", "smtp"],
        )
        self.assertEqual(metrics["subset_accuracy"], 0.5)
        self.assertEqual(metrics["binary_accuracy"], 0.75)
        self.assertEqual(metrics["detection_accuracy"], 0.5)
        self.assertEqual(metrics["per_label"]["ftp"]["predicted_positives"], 2)
        self.assertEqual(metrics["per_label"]["ftp"]["accuracy"], 0.5)

    def test_each_label_has_one_consistent_set_of_metrics(self):
        actual = np.repeat([1, 0, 0, 1], [3561, 812, 1146, 184]).astype(np.float32)
        probability = np.repeat([0.9, 0.1, 0.9, 0.1], [3561, 812, 1146, 184]).astype(np.float32)

        class FixedModel:
            def predict_proba(self, inputs):
                return torch.from_numpy(np.column_stack([probability, 1 - probability]))

        metrics = evaluate_model(
            FixedModel(), np.zeros((len(actual), 1), dtype=np.float32),
            np.column_stack([actual, 1 - actual]), 0.5, ["http", "other"],
        )
        http = metrics["per_label"]["http"]
        self.assertEqual(set(http), {
            "positives", "predicted_positives", "accuracy", "precision",
            "recall", "f1", "confusion_counts", "auc",
        })
        self.assertEqual(http["confusion_counts"], {"tp": 3561, "tn": 812, "fp": 1146, "fn": 184})
        self.assertAlmostEqual(http["accuracy"], 0.7667894090829388)
        self.assertAlmostEqual(http["precision"], 0.7565328234544296)
        self.assertAlmostEqual(http["recall"], 0.95086782376502)
        self.assertAlmostEqual(http["f1"], 0.842640795078088)
        for label in metrics["per_label"].values():
            self.assertNotIn("paper_equations", label)

    def test_pickle_bundle_round_trip_preserves_predictions(self):
        preprocessor = TabularPreprocessor(["spkts", "sbytes", "proto"])
        frame = pd.DataFrame(
            {
                "spkts": [1.0, 2.0],
                "sbytes": [10.0, 20.0],
                "proto": ["udp", "tcp"],
            }
        )
        inputs = preprocessor.fit_transform(frame)
        torch.manual_seed(4)
        model = L2RMLP(input_dim=3, output_dim=4)
        model.eval()
        with torch.no_grad():
            expected = model.predict_proba(torch.from_numpy(inputs)).numpy()

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "model.pkl"
            save_bundle(
                path,
                model,
                preprocessor,
                ["spkts", "sbytes", "proto"],
                ["ftp", "smtp", "http", "ssh"],
                0.5,
                {},
                {},
            )
            loaded, bundle = load_bundle(path)
            with torch.no_grad():
                actual = loaded.predict_proba(torch.from_numpy(inputs)).numpy()

        np.testing.assert_allclose(actual, expected)
        self.assertEqual(bundle["selected_features"], ["spkts", "sbytes", "proto"])
        self.assertEqual(bundle["preprocessor"].label_encoders["proto"].classes_.tolist(),
                         ["tcp", "udp"])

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

    def test_headered_csv_does_not_read_neighboring_feature_schema(self):
        frame = pd.DataFrame(
            {
                "service": ["ftp", "http"],
                "label": [1, 0],
                "sbytes": [100, 20],
            }
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "UNSW_NB15_training-set.csv"
            frame.to_csv(path, index=False)
            schema = Path(directory) / "UNSW-NB15_features.csv"
            schema.write_bytes(b"name,description\nproto,\x92\n")
            loaded, _ = load_dataset(path)
        pd.testing.assert_frame_equal(loaded, frame)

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

