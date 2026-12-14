"""DNS byte classifier following Figure 1 and Equations 2–6 of Jia and Wang."""

import torch
from torch import nn
from torch.nn import functional as F

from detection.detectors.MambaDNS.packets import PACKET_BYTES


PAPER_WIDTH = 256
PAPER_STATE_SIZE = 64
PAPER_EXPAND = 4


def apply_transition(matrix: torch.Tensor, state: torch.Tensor) -> torch.Tensor:
    return (matrix @ state.unsqueeze(-1)).squeeze(-1)


def selective_scan(transition: torch.Tensor, drive: torch.Tensor) -> torch.Tensor:
    """Compute Eq. 5 with zero initial state using associative affine composition.

    ``transition`` is [batch, time, state, state] and ``drive`` is
    [batch, time, state]. Compose adjacent steps, scan those pairs, and recover
    the intervening states.
    """
    length = drive.shape[1]
    if length <= 1:
        return drive

    paired_end = length - length % 2
    even_a, odd_a = transition[:, :paired_end:2], transition[:, 1:paired_end:2]
    even_b, odd_b = drive[:, :paired_end:2], drive[:, 1:paired_end:2]
    odd_states = selective_scan(odd_a @ even_a, apply_transition(odd_a, even_b) + odd_b)
    previous = torch.cat((torch.zeros_like(odd_states[:, :1]), odd_states[:, :-1]), dim=1)
    even_states = apply_transition(even_a, previous) + even_b
    states = torch.stack((even_states, odd_states), dim=2).flatten(1, 2)
    if paired_end < length:
        final_state = apply_transition(transition[:, -1:], odd_states[:, -1:]) + drive[:, -1:]
        states = torch.cat((states, final_state), dim=1)
    return states


class MambaBlock(nn.Module):
    def __init__(self, width: int, state_size: int, expand: int, kernel_size: int = 5):
        super().__init__()
        self.inner = width * expand
        self.state_size = state_size
        self.signal_projection = nn.Linear(width, self.inner)
        self.gate_projection = nn.Linear(width, width)
        self.convolution = nn.Conv1d(
            self.inner, self.inner, kernel_size, padding=kernel_size - 1, groups=self.inner
        )
        self.transition_projection = nn.Linear(width, state_size * state_size)
        self.drive_projection = nn.Linear(width, state_size * self.inner)
        self.observation_projection = nn.Linear(width, state_size * self.inner)
        self.skip = nn.Parameter(torch.ones(self.inner))
        self.output_projection = nn.Linear(self.inner, width)

        # The paper leaves initialization unspecified. A starts at 0.5 I, but
        # remains an unconstrained token-dependent linear projection afterward.
        with torch.no_grad():
            self.transition_projection.weight.zero_()
            self.transition_projection.bias.copy_(0.5 * torch.eye(state_size).flatten())

    def forward(self, inputs: torch.Tensor) -> torch.Tensor:
        signal = self.signal_projection(inputs).transpose(1, 2)
        convolved = self.convolution(signal)[..., :inputs.shape[1]]
        signal = F.silu(convolved.transpose(1, 2))

        transition = self.transition_projection(inputs).unflatten(-1, (self.state_size, self.state_size))
        drive_matrix = self.drive_projection(inputs).unflatten(-1, (self.state_size, self.inner))
        drive = apply_transition(drive_matrix, signal)
        states = selective_scan(transition, drive)

        # The stated C shape is state-by-channel. Contract its state axis to
        # get the channel vector required by Eq. 5 and the post-SSM projection.
        observation = self.observation_projection(inputs).unflatten(-1, (self.state_size, self.inner))
        observed = apply_transition(observation.transpose(-1, -2), states) + self.skip * signal
        return self.output_projection(observed) * F.silu(self.gate_projection(inputs))


class MambaClassifier(nn.Module):
    def __init__(self, width: int = PAPER_WIDTH, state_size: int = PAPER_STATE_SIZE,
                 expand: int = PAPER_EXPAND):
        super().__init__()
        self.embedding = nn.Embedding(256, width)
        self.blocks = nn.Sequential(*(MambaBlock(width, state_size, expand) for _ in range(3)))
        self.classifier = nn.Sequential(
            nn.Flatten(start_dim=1), nn.Dropout(0.2), nn.Linear(PACKET_BYTES * width, 2)
        )

    def forward(self, packets: torch.Tensor, lengths: torch.Tensor) -> torch.Tensor:
        # Eq. 6 preserves the sequence and the paper explicitly retains zero
        # bytes as padding. The readout sees every position of the fixed input.
        return self.classifier(self.blocks(self.embedding(packets.long())))
