"""
Track A: ML & DL AES Vulnerability Detection Package.
Provides Google/C2SP Wycheproof vector integration, 11-class dataset construction
(1 PASS baseline + 10 most common AES vulnerabilities), 22-feature + 64-step trace
extraction, and 6-model training/evaluation/inference (3 ML + 3 DL PyTorch).
"""

from .dataset_builder import (
    AES_10_VULNERABILITIES_CATALOG,
    CLASS_DESCRIPTIONS,
    CLASS_LABELS,
    FEATURE_NAMES,
    SHORT_CLASS_LABELS,
    build_full_dataset,
    extract_session_features_and_trace,
)
from .models_dl import Crypto1DCNN, CryptoBiLSTM, CryptoMLP
from .trainer_evaluator import TrackAInferenceEngine, train_and_evaluate_all

__all__ = [
    "AES_10_VULNERABILITIES_CATALOG",
    "CLASS_DESCRIPTIONS",
    "CLASS_LABELS",
    "FEATURE_NAMES",
    "SHORT_CLASS_LABELS",
    "build_full_dataset",
    "extract_session_features_and_trace",
    "CryptoMLP",
    "Crypto1DCNN",
    "CryptoBiLSTM",
    "TrackAInferenceEngine",
    "train_and_evaluate_all",
]
