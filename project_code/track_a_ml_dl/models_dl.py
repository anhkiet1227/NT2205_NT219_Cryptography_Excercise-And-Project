"""
Track A: Deep Learning Architectures (PyTorch) for 10 AES Vulnerability Classes + 1 Secure Baseline.
Includes:
  1. CryptoMLP: Deep Multi-Layer Perceptron on 22 cryptographic statistical & timing features
  2. Crypto1DCNN: 1D Convolutional Neural Network on 64-step telemetry traces + feature fusion
  3. CryptoBiLSTM: Bidirectional LSTM with Temporal Attention on cryptographic sequence traces
"""

from __future__ import annotations

import torch
import torch.nn as nn


class CryptoMLP(nn.Module):
    """Deep Multi-Layer Perceptron with BatchNorm and GELU activation."""

    def __init__(self, in_features: int = 22, num_classes: int = 11):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(in_features, 160),
            nn.BatchNorm1d(160),
            nn.GELU(),
            nn.Dropout(0.18),
            nn.Linear(160, 128),
            nn.BatchNorm1d(128),
            nn.GELU(),
            nn.Dropout(0.15),
            nn.Linear(128, 64),
            nn.BatchNorm1d(64),
            nn.GELU(),
            nn.Linear(64, num_classes),
        )

    def forward(self, x_tab: torch.Tensor, x_seq: torch.Tensor | None = None) -> torch.Tensor:
        return self.net(x_tab)


class Crypto1DCNN(nn.Module):
    """
    1D Convolutional Neural Network inspired by ASCAD / SCA-CNN architectures,
    processing the 64-step cryptographic trace and fusing with the 22 tabular features.
    """

    def __init__(self, in_features: int = 22, seq_len: int = 64, num_classes: int = 11):
        super().__init__()
        self.conv_branch = nn.Sequential(
            nn.Conv1d(1, 32, kernel_size=5, padding=2),
            nn.BatchNorm1d(32),
            nn.ReLU(),
            nn.MaxPool1d(kernel_size=2),  # 64 -> 32
            nn.Conv1d(32, 64, kernel_size=5, padding=2),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.MaxPool1d(kernel_size=2),  # 32 -> 16
            nn.Conv1d(64, 64, kernel_size=3, padding=1),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.AdaptiveAvgPool1d(4),      # -> 64 * 4 = 256
        )
        self.tab_branch = nn.Sequential(
            nn.Linear(in_features, 96),
            nn.BatchNorm1d(96),
            nn.ReLU(),
        )
        self.classifier = nn.Sequential(
            nn.Linear(256 + 96, 160),
            nn.BatchNorm1d(160),
            nn.ReLU(),
            nn.Dropout(0.18),
            nn.Linear(160, num_classes),
        )

    def forward(self, x_tab: torch.Tensor, x_seq: torch.Tensor) -> torch.Tensor:
        seq_in = x_seq.unsqueeze(1)
        c_feat = self.conv_branch(seq_in).flatten(1)
        t_feat = self.tab_branch(x_tab)
        combined = torch.cat([c_feat, t_feat], dim=1)
        return self.classifier(combined)


class CryptoBiLSTM(nn.Module):
    """
    Bidirectional LSTM with Temporal Attention over the 64-step telemetry trace
    (grouped into 16 time steps of 4 channels) fused with 22 tabular features.
    """

    def __init__(self, in_features: int = 22, seq_len: int = 64, num_classes: int = 11):
        super().__init__()
        self.steps = 16
        self.channels = seq_len // self.steps
        self.lstm = nn.LSTM(
            input_size=self.channels,
            hidden_size=56,
            num_layers=2,
            batch_first=True,
            bidirectional=True,
            dropout=0.15,
        )
        self.attn_weights = nn.Linear(112, 1)
        self.tab_proj = nn.Sequential(
            nn.Linear(in_features, 96),
            nn.BatchNorm1d(96),
            nn.GELU(),
        )
        self.head = nn.Sequential(
            nn.Linear(112 + 96, 128),
            nn.BatchNorm1d(128),
            nn.GELU(),
            nn.Dropout(0.15),
            nn.Linear(128, num_classes),
        )

    def forward(self, x_tab: torch.Tensor, x_seq: torch.Tensor) -> torch.Tensor:
        b = x_seq.size(0)
        seq_reshaped = x_seq.view(b, self.steps, self.channels)
        lstm_out, _ = self.lstm(seq_reshaped)  # (B, 16, 112)
        attn_scores = torch.softmax(self.attn_weights(lstm_out), dim=1)  # (B, 16, 1)
        context = torch.sum(lstm_out * attn_scores, dim=1)  # (B, 112)
        t_feat = self.tab_proj(x_tab)
        combined = torch.cat([context, t_feat], dim=1)
        return self.head(combined)
