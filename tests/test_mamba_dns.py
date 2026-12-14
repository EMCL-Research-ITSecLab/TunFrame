import base64
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import torch

from detection.detectors.MambaDNS.artifact import load_bundle, save_bundle
from detection.detectors.MambaDNS.detector import MambaDNSDetector
from detection.detectors.MambaDNS.model import MambaBlock, MambaClassifier, selective_scan
from detection.detectors.MambaDNS.packets import PACKET_BYTES, encode_query
from detection.detectors.MambaDNS.train import Query, load_queries, read_capture, split_queries


def query_bytes(flags=0):
    header = struct.pack("!HHHHHH", 0x1234, flags, 1, 0, 0, 0)
    return header + b"\x07example\x03com\x00\x00\x01\x00\x01"


class MambaDNSTests(unittest.TestCase):
    def test_selective_scan_matches_reference_recurrence_and_gradients(self):
        rng = torch.Generator().manual_seed(7)
        for width in (1, 2, 5, 8):
            with self.subTest(width=width):
                transition = torch.randn(2, width, 4, 4, generator=rng, dtype=torch.float64)
                transition = (transition * 0.25).requires_grad_()
                drive = torch.randn(2, width, 4, generator=rng, dtype=torch.float64, requires_grad=True)
                state = torch.zeros_like(drive[:, 0])
                expected_steps = []
                for step in range(width):
                    state = torch.einsum("bij,bj->bi", transition[:, step], state) + drive[:, step]
                    expected_steps.append(state)
                expected = torch.stack(expected_steps, dim=1)
                actual = selective_scan(transition, drive)
                torch.testing.assert_close(actual, expected)
                expected_grads = torch.autograd.grad(expected.square().sum(), (transition, drive))
                actual_grads = torch.autograd.grad(actual.square().sum(), (transition, drive), materialize_grads=True)
                torch.testing.assert_close(actual_grads, expected_grads)

    def test_block_matches_direct_recurrence_and_projects_before_gating(self):
        rng = torch.Generator().manual_seed(7)
        block = MambaBlock(width=3, state_size=2, expand=2).double()
        inputs = torch.randn(2, 5, 3, generator=rng, dtype=torch.float64)
        with torch.no_grad():
            block.transition_projection.weight.fill_(0.1)
            signal = block.signal_projection(inputs).transpose(1, 2)
            signal = torch.nn.functional.silu(block.convolution(signal)[..., :5]).transpose(1, 2)
            transitions = block.transition_projection(inputs).reshape(2, 5, 2, 2)
            drives = block.drive_projection(inputs).reshape(2, 5, 2, 6)
            observations = block.observation_projection(inputs).reshape(2, 5, 2, 6)
            state = inputs.new_zeros(2, 2)
            outputs = []
            for byte in range(5):
                state = torch.einsum("bij,bj->bi", transitions[:, byte], state)
                state = state + torch.einsum("bij,bj->bi", drives[:, byte], signal[:, byte])
                output = torch.einsum("bij,bi->bj", observations[:, byte], state) + block.skip * signal[:, byte]
                outputs.append(output)
            gate = torch.nn.functional.silu(block.gate_projection(inputs))
            expected = block.output_projection(torch.stack(outputs, dim=1)) * gate
            torch.testing.assert_close(block(inputs), expected)

    def test_default_architecture_matches_table_one(self):
        with torch.device("meta"):
            model = MambaClassifier()
        self.assertEqual(model.embedding.weight.shape, (256, 256))
        self.assertEqual(len(model.blocks), 3)
        for block in model.blocks:
            self.assertEqual(block.state_size, 64)
            self.assertEqual(block.inner, 1024)
            self.assertEqual(block.convolution.kernel_size, (5,))
        self.assertEqual(model.classifier[1].p, 0.2)
        self.assertEqual(model.classifier[-1].out_features, 2)

    def test_query_wire_bytes_and_padding(self):
        payload = query_bytes()
        self.assertEqual(encode_query(payload), (payload.ljust(PACKET_BYTES, b"\0"), len(payload)))
        long_payload = payload + b"\x01" * PACKET_BYTES
        self.assertEqual(encode_query(long_payload), (long_payload[:PACKET_BYTES], PACKET_BYTES))
        self.assertIsNone(encode_query(query_bytes(flags=0x8000)))
        self.assertIsNone(encode_query(b"short"))

    def test_readout_keeps_all_padded_byte_positions(self):
        model = MambaClassifier(width=2, state_size=2, expand=1).eval()
        model.blocks = torch.nn.Identity()
        packets = torch.zeros(2, PACKET_BYTES, dtype=torch.long)
        packets[1, -1] = 1
        with torch.inference_mode():
            model.embedding.weight.zero_()
            model.embedding.weight[1, 0] = 1
            model.classifier[-1].weight.zero_()
            model.classifier[-1].bias.zero_()
            model.classifier[-1].weight[1, -2] = 1
            logits = model(packets, torch.tensor([12, 12]))
        torch.testing.assert_close(logits, torch.tensor([[0.0, 0.0], [0.0, 1.0]]))

    def test_holdout_groups_by_query_name(self):
        packet, length = encode_query(query_bytes())
        examples = [
            Query(packet, length, f"query-{name}.example", name % 2, "capture.pcap")
            for name in range(24) for _ in range(3)
        ]
        train, test = split_queries(examples, seed=42)
        self.assertEqual(len(train) + len(test), len(examples))
        self.assertTrue({row.name for row in train}.isdisjoint(row.name for row in test))
        self.assertEqual({row.label for row in test}, {0, 1})

    def test_capture_uses_same_query_filter_for_both_labels(self):
        raw = query_bytes()
        packet, length = encode_query(raw)
        display_filter = "udp && dns.qry.name && dns.flags.response == 0"
        with patch("detection.detectors.MambaDNS.train.subprocess.Popen") as launch, patch(
            "detection.detectors.MambaDNS.train.get_registered_domain", return_value="example.com"
        ):
            process = launch.return_value.__enter__.return_value
            process.stdout = [f"example.com\t{raw.hex()}\n"]
            process.wait.return_value = 0
            for label in (0, 1):
                with self.subTest(label=label):
                    queries = read_capture(Path("capture.pcap"), label=label)
                    command = launch.call_args.args[0]
                    self.assertEqual(command[command.index("-Y") + 1], display_filter)
                    self.assertEqual(queries, [Query(packet, length, "example.com", label, "capture.pcap")])

    def test_tunneling_directory_takes_precedence_over_tunnel_alias(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("benign", "tunneling", "tunnel"):
                capture = root / name / f"{name}.pcap"
                capture.parent.mkdir()
                capture.touch()

            def read_example(path, label):
                packet, length = encode_query(bytes([label]) + query_bytes()[1:])
                return [Query(packet, length, path.stem, label, path.name)]

            with patch("detection.detectors.MambaDNS.train.read_capture", side_effect=read_example):
                examples, sources = load_queries(root, per_class=None, seed=42)

        self.assertEqual(set(sources), {"benign/benign.pcap", "tunneling/tunneling.pcap"})
        self.assertEqual([(query.name, query.label) for query in examples], [("benign", 0), ("tunneling", 1)])

    def test_native_bundle_loads_and_detector_alarms_on_registered_domain(self):
        config = {"width": 4, "state_size": 2, "expand": 1}
        model = MambaClassifier(**config).eval()
        with torch.no_grad():
            model.classifier[-1].weight.zero_()
            model.classifier[-1].bias.copy_(torch.tensor([-2., 2.]))
        payload = base64.b64encode(query_bytes()).decode("ascii")
        event = {
            "dns": {"qname": "www.example.com", "flags": {"qr": False}},
            "network": {"protocol": "UDP"},
            "extracted": {"dns_payload": payload},
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "mamba_dns.pkl"
            save_bundle(path, model, config, {}, {})
            loaded, _ = load_bundle(path)
            for key, parameter in loaded.state_dict().items():
                torch.testing.assert_close(parameter, model.state_dict()[key])
            with patch.dict("os.environ", {"MAMBA_DNS_MODEL_PATH": str(path)}):
                detector = MambaDNSDetector()

        with patch("detection.detectors.MambaDNS.detector.get_registered_domain", return_value="example.com"):
            detector.detect({**event, "extracted": {"dns_payload": "bad base64"}})
            self.assertEqual(detector.alarms, set())
            detector.detect(event)
        self.assertEqual(detector.alarms, {"example.com"})


if __name__ == "__main__":
    unittest.main()
