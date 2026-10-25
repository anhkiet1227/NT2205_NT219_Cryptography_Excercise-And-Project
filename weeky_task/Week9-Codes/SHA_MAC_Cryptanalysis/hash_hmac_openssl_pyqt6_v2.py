#!/usr/bin/env python3
"""Week 09: SHA-2, SHA-3 and HMAC visual laboratory (OpenSSL CLI backend).

Dependencies: Python 3.10+, PyQt6, OpenSSL CLI (3.x recommended).
All cryptography is performed by OpenSSL, never a home-grown hash implementation.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from length_extension_core_v2 import TokenDemo, glue_padding, extend_sha256

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QFileDialog, QFormLayout, QGroupBox,
    QHBoxLayout, QLabel, QLineEdit, QMainWindow, QMessageBox, QPushButton, QScrollArea,
    QPlainTextEdit, QSplitter, QSpinBox, QTabWidget, QVBoxLayout, QWidget
)

ALGORITHMS = (
    'SHA-224', 'SHA-256', 'SHA-384', 'SHA-512',
    'SHA-512/224', 'SHA-512/256',
    'SHA3-224', 'SHA3-256', 'SHA3-384', 'SHA3-512',
)
SHAKE_ALGORITHMS = ('SHAKE128', 'SHAKE256')
HASH_ALGORITHMS = ALGORITHMS + SHAKE_ALGORITHMS
OPENSSL_NAMES = {
    'SHA-224': 'sha224', 'SHA-256': 'sha256',
    'SHA-384': 'sha384', 'SHA-512': 'sha512',
    'SHA-512/224': 'sha512-224', 'SHA-512/256': 'sha512-256',
    'SHA3-224': 'sha3-224', 'SHA3-256': 'sha3-256',
    'SHA3-384': 'sha3-384', 'SHA3-512': 'sha3-512',
    'SHAKE128': 'shake128', 'SHAKE256': 'shake256',
}
MODES = ('Text (UTF-8)', 'Hexadecimal', 'Base64', 'File')
OUTPUT_MODES = ('Hexadecimal', 'Base64')
MAX_INMEMORY = 32 * 1024 * 1024  # Refuse huge text inputs; files stream.


def parse_input(text: str, mode: str) -> bytes:
    if mode == 'Text (UTF-8)':
        value = text.encode('utf-8')
    elif mode == 'Hexadecimal':
        s = re.sub(r'\s+', '', text)
        if len(s) % 2 or not re.fullmatch(r'[0-9a-fA-F]*', s):
            raise ValueError('Hex requires an even number of valid hexadecimal digits.')
        value = bytes.fromhex(s)
    elif mode == 'Base64':
        try:
            value = base64.b64decode(re.sub(r'\s+', '', text), validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError('Invalid Base64 input.') from exc
    else:
        raise ValueError('File mode is processed as a streaming input, not as text.')
    if len(value) > MAX_INMEMORY:
        raise ValueError('Input exceeds 32 MiB; use File mode to stream large data.')
    return value


def fmt(data: bytes, mode: str) -> str:
    return data.hex() if mode == 'Hexadecimal' else base64.b64encode(data).decode('ascii')


class OpenSSLEngine:
    def __init__(self, executable: str = 'openssl'):
        self.executable = executable

    def version(self) -> str:
        p = subprocess.run([self.executable, 'version'], capture_output=True, text=True,
                           timeout=10, check=False)
        if p.returncode:
            raise RuntimeError(p.stderr.strip() or 'OpenSSL is unavailable.')
        return p.stdout.strip()

    def digest(self, algorithm: str, data: bytes | None = None,
               path: str | None = None, key: bytes | None = None,
               xof_bytes: int | None = None) -> bytes:
        """OpenSSL dgst binary output. Files use stdin streaming, avoiding shell quoting.

        The HMAC secret is encoded in process arguments as hexkey, which may be
        visible to local process observers. Suitable for teaching, not production.
        """
        if (data is None) == (path is None):
            raise ValueError('Exactly one of data and path must be provided.')
        if algorithm in SHAKE_ALGORITHMS:
            if key is not None:
                raise ValueError('HMAC-SHAKE is not defined for this laboratory; use KMAC for keyed XOFs.')
            if xof_bytes is None or not 1 <= xof_bytes <= 65536:
                raise ValueError('SHAKE output length must be 1–65536 bytes.')
        elif xof_bytes is not None:
            raise ValueError('Output-length control is only available for SHAKE algorithms.')
        cmd = [self.executable, 'dgst', '-' + OPENSSL_NAMES[algorithm], '-binary']
        if xof_bytes is not None:
            cmd += ['-xoflen', str(xof_bytes)]
        if key is not None:
            if not key:
                raise ValueError('HMAC key must not be empty for this laboratory.')
            cmd += ['-mac', 'HMAC', '-macopt', 'hexkey:' + key.hex()]
        try:
            if path is not None:
                with open(path, 'rb') as input_file:
                    result = subprocess.run(cmd, stdin=input_file, capture_output=True,
                                            timeout=120, check=False)
            else:
                result = subprocess.run(cmd, input=data, capture_output=True,
                                        timeout=120, check=False)
        except FileNotFoundError as exc:
            raise RuntimeError('OpenSSL CLI not found. Set its executable path in the app.') from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError('OpenSSL operation timed out (120 s).') from exc
        if result.returncode:
            raise RuntimeError(result.stderr.decode('utf-8', errors='replace').strip()
                               or f'OpenSSL exit code {result.returncode}')
        return result.stdout


class InputPanel(QGroupBox):
    def __init__(self, name: str = 'Message input'):
        super().__init__(name)
        layout = QVBoxLayout(self)
        controls = QHBoxLayout()
        self.mode = QComboBox()
        self.mode.addItems(MODES)
        self.browse = QPushButton('Browse file…')
        controls.addWidget(QLabel('Input:'))
        controls.addWidget(self.mode, 1)
        controls.addWidget(self.browse)
        layout.addLayout(controls)
        self.text = QPlainTextEdit()
        self.text.setPlaceholderText('Type text, hexadecimal bytes, Base64 bytes, or select a file…')
        self.text.setMinimumHeight(100)
        layout.addWidget(self.text)
        buttons = QHBoxLayout()
        self.paste_btn = QPushButton('Paste')
        self.copy_btn = QPushButton('Copy input')
        self.clear_btn = QPushButton('Clear input')
        for b in (self.paste_btn, self.copy_btn, self.clear_btn):
            buttons.addWidget(b)
        layout.addLayout(buttons)
        self.mode.currentTextChanged.connect(self._update_mode)
        self.browse.clicked.connect(self._browse)
        self.paste_btn.clicked.connect(lambda: self.text.setPlainText(QApplication.clipboard().text()))
        self.copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(self.text.toPlainText()))
        self.clear_btn.clicked.connect(self.text.clear)
        self._update_mode()

    def _update_mode(self, *_):
        is_file = self.mode.currentText() == 'File'
        self.browse.setVisible(is_file)
        self.text.setPlaceholderText('Full path to input file…' if is_file else 'Enter input data…')

    def _browse(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Select input file')
        if path:
            self.mode.setCurrentText('File')
            self.text.setPlainText(path)

    def value(self) -> tuple[bytes | None, str | None, int]:
        s = self.text.toPlainText()
        if self.mode.currentText() == 'File':
            path = s.strip().strip('"')
            if not os.path.isfile(path):
                raise ValueError('Select an existing input file.')
            return None, path, os.stat(path).st_size
        raw = parse_input(s, self.mode.currentText())
        return raw, None, len(raw)


class OutputPanel(QGroupBox):
    def __init__(self, title: str = 'Digest / tag output'):
        super().__init__(title)
        layout = QVBoxLayout(self)
        top = QHBoxLayout()
        self.mode = QComboBox()
        self.mode.addItems(OUTPUT_MODES)
        top.addWidget(QLabel('Output encoding:'))
        top.addWidget(self.mode)
        top.addStretch(1)
        layout.addLayout(top)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setMinimumHeight(65)
        layout.addWidget(self.output)
        buttons = QHBoxLayout()
        self.copy_btn = QPushButton('Copy output')
        self.clear_btn = QPushButton('Clear output')
        buttons.addWidget(self.copy_btn)
        buttons.addWidget(self.clear_btn)
        layout.addLayout(buttons)
        self.copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(self.output.toPlainText()))
        self.clear_btn.clicked.connect(self.clear)
        self.mode.currentTextChanged.connect(self.update_format)
        self.raw: bytes | None = None

    def set_bytes(self, raw: bytes):
        self.raw = raw
        self.update_format()

    def update_format(self, *_):
        self.output.setPlainText(fmt(self.raw, self.mode.currentText()) if self.raw is not None else '')

    def clear(self):
        self.raw = None
        self.output.clear()


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('Week 09 • SHA-2 / SHA-3 / SHAKE / HMAC + Length Extension • v4')
        self.resize(1180, 850)
        self.engine = OpenSSLEngine()
        root = QWidget()
        layout = QVBoxLayout(root)
        line = QHBoxLayout()
        line.addWidget(QLabel('OpenSSL executable:'))
        self.executable = QLineEdit(shutil.which('openssl') or 'openssl')
        self.executable.setPlaceholderText('openssl or C:/Program Files/OpenSSL-Win64/bin/openssl.exe')
        line.addWidget(self.executable, 1)
        test_btn = QPushButton('Check OpenSSL')
        test_btn.clicked.connect(self.check_openssl)
        line.addWidget(test_btn)
        layout.addLayout(line)
        self.tabs = QTabWidget()
        layout.addWidget(self.tabs, 1)
        self.tabs.addTab(self.make_hash_tab(), '1. SHA-2 / SHA-3 / SHAKE')
        self.tabs.addTab(self.make_hmac_tab(), '2. HMAC (SHA-2 / SHA-3)')
        self.tabs.addTab(self.make_attack_tab(), '3. Authorization token: extension vs HMAC')
        self.tabs.addTab(self.make_verify_tab(), '4. Verify SHA / SHAKE / HMAC')
        self.tabs.addTab(self.make_test_tab(), '5. Known-answer tests')
        logbox = QGroupBox('Session logs (no input data or secret key logged)')
        logs = QVBoxLayout(logbox)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMinimumHeight(120)
        logs.addWidget(self.log)
        log_actions = QHBoxLayout()
        for caption, cb in (
            ('Copy logs', lambda: QApplication.clipboard().setText(self.log.toPlainText())),
            ('Clear logs', self.log.clear),
            ('Save logs…', self.save_logs),
        ):
            b = QPushButton(caption)
            b.clicked.connect(cb)
            log_actions.addWidget(b)
        logs.addLayout(log_actions)
        layout.addWidget(logbox)
        self.setCentralWidget(root)
        self.statusBar().showMessage('Ready. SHA-2/SHA-3/SHAKE and HMAC use OpenSSL.')
        self.note('Ready: educational OpenSSL command-line laboratory.')
        self.issue_demo()

    def _algorithm(self, parent: QVBoxLayout, allow_shake: bool = False) -> QComboBox:
        row = QHBoxLayout()
        combo = QComboBox()
        combo.addItems(HASH_ALGORITHMS if allow_shake else ALGORITHMS)
        combo.setCurrentText('SHA-256')
        row.addWidget(QLabel('Digest algorithm:'))
        row.addWidget(combo, 1)
        parent.addLayout(row)
        return combo

    def _xof_controls(self, layout: QVBoxLayout, algorithm: QComboBox) -> QSpinBox:
        line = QHBoxLayout()
        label = QLabel('SHAKE output length (bytes):')
        length = QSpinBox()
        length.setRange(1, 65536)
        length.setValue(32)
        length.setToolTip('SHAKE is an extendable-output function. Length is in BYTES, not bits.')
        line.addWidget(label)
        line.addWidget(length)
        line.addStretch(1)
        layout.addLayout(line)
        def update(*_):
            is_shake = algorithm.currentText() in SHAKE_ALGORITHMS
            label.setVisible(is_shake)
            length.setVisible(is_shake)
            if algorithm.currentText() == 'SHAKE128':
                length.setValue(32)
            elif algorithm.currentText() == 'SHAKE256':
                length.setValue(64)
        algorithm.currentTextChanged.connect(update)
        update()
        return length

    def _sync_verify_modes(self, *_):
        is_hmac = self.verify_is_hmac.isChecked()
        selected = self.verify_alg.currentText()
        # SHAKE is intentionally available only for unkeyed digest verification.
        if is_hmac:
            if selected in SHAKE_ALGORITHMS:
                self.verify_alg.setCurrentText('SHA3-256')
            for alg in SHAKE_ALGORITHMS:
                index = self.verify_alg.findText(alg)
                self.verify_alg.model().item(index).setEnabled(False)
        else:
            for alg in SHAKE_ALGORITHMS:
                index = self.verify_alg.findText(alg)
                self.verify_alg.model().item(index).setEnabled(True)
        self.verify_key.setEnabled(is_hmac)
        self.verify_key_mode.setEnabled(is_hmac)

    def make_hash_tab(self):
        tab, layout = QWidget(), QVBoxLayout()
        tab.setLayout(layout)
        self.hash_alg = self._algorithm(layout, allow_shake=True)
        self.hash_xof = self._xof_controls(layout, self.hash_alg)
        self.hash_in = InputPanel()
        self.hash_out = OutputPanel('Message digest H(M)')
        layout.addWidget(self.hash_in)
        run = QPushButton('Compute SHA digest with OpenSSL')
        run.clicked.connect(self.compute_hash)
        layout.addWidget(run)
        layout.addWidget(self.hash_out)
        layout.addStretch(1)
        return tab

    def make_key_controls(self, layout: QVBoxLayout, title: str):
        box = QGroupBox(title)
        form = QFormLayout(box)
        key = QLineEdit()
        key.setEchoMode(QLineEdit.EchoMode.Password)
        key.setPlaceholderText('Enter secret key; never stored in logs')
        kind = QComboBox()
        kind.addItems(['Text (UTF-8)', 'Hexadecimal', 'Base64'])
        show = QCheckBox('Show key')
        show.toggled.connect(lambda checked: key.setEchoMode(
            QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password))
        tools = QHBoxLayout()
        copy_key = QPushButton('Copy key')
        clear_key = QPushButton('Clear key')
        copy_key.clicked.connect(lambda: QApplication.clipboard().setText(key.text()))
        clear_key.clicked.connect(key.clear)
        tools.addWidget(show)
        tools.addWidget(copy_key)
        tools.addWidget(clear_key)
        form.addRow('Key input encoding:', kind)
        form.addRow('Secret key:', key)
        form.addRow(tools)
        layout.addWidget(box)
        return key, kind

    def make_hmac_tab(self):
        tab, layout = QWidget(), QVBoxLayout()
        tab.setLayout(layout)
        self.hmac_alg = self._algorithm(layout)
        self.hmac_key, self.hmac_key_mode = self.make_key_controls(layout, 'HMAC secret key')
        self.hmac_in = InputPanel()
        layout.addWidget(self.hmac_in)
        run = QPushButton('Compute HMAC with OpenSSL')
        run.clicked.connect(self.compute_hmac)
        layout.addWidget(run)
        self.hmac_out = OutputPanel('HMAC tag')
        layout.addWidget(self.hmac_out)
        layout.addStretch(1)
        return tab

    def make_attack_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        header = QLabel('LOCAL EDUCATIONAL SIMULATION: a toy web API signs raw authorization bytes. '
                        'The intentionally vulnerable scheme is SHA256(secret || token); '
                        'the corrected scheme is HMAC-SHA256. No network requests are made.')
        header.setWordWrap(True)
        layout.addWidget(header)

        self.demo = TokenDemo()
        secret_box = QGroupBox('Server configuration — instructor-only secret key')
        secret_layout = QVBoxLayout(secret_box)
        secret_info = QLabel('Configure the simulated server key here. The attacker still sees only the issued message/tag, '
                             'and must independently guess its BYTE length. Never use a real credential in this lab.')
        secret_info.setWordWrap(True)
        secret_layout.addWidget(secret_info)
        self.demo_key, self.demo_key_mode = self.make_key_controls(secret_layout, 'Custom key value (Text / Hex / Base64)')
        self.demo_key.setPlaceholderText('Enter an instructor-chosen lab key, then Apply secret key')
        self.demo_key.setText('week09-demo-secret')
        key_buttons = QHBoxLayout()
        apply_key = QPushButton('Apply secret key and issue new token')
        apply_key.clicked.connect(self.apply_demo_key)
        random_key = QPushButton('Generate random server key')
        random_key.clicked.connect(self.rotate_demo)
        key_buttons.addWidget(apply_key)
        key_buttons.addWidget(random_key)
        secret_layout.addLayout(key_buttons)
        layout.addWidget(secret_box)

        settings = QHBoxLayout()
        settings.addWidget(QLabel('Attacker key-length guess (bytes):'))
        self.attack_guess = QSpinBox()
        self.attack_guess.setRange(0, 256)
        self.attack_guess.setValue(16)
        settings.addWidget(self.attack_guess)
        settings.addWidget(QLabel('Attacker estimate, independent of server-key input.'))
        settings.addStretch()
        layout.addLayout(settings)

        intro = QGroupBox('Step 1 — Issue a viewer token')
        box = QVBoxLayout(intro)
        self.demo_payload = QPlainTextEdit()
        self.demo_payload.setReadOnly(True)
        self.demo_payload.setMaximumHeight(80)
        self.demo_vulnerable_tag = QLineEdit()
        self.demo_vulnerable_tag.setReadOnly(True)
        self.demo_secure_tag = QLineEdit()
        self.demo_secure_tag.setReadOnly(True)
        box.addWidget(QLabel('Original token (UTF-8 text):'))
        box.addWidget(self.demo_payload)
        box.addWidget(QLabel('Unsafe SHA256(K || token) tag:'))
        box.addWidget(self.demo_vulnerable_tag)
        box.addWidget(QLabel('Secure HMAC-SHA256 tag for the SAME token:'))
        box.addWidget(self.demo_secure_tag)
        issue_buttons = QHBoxLayout()
        issue = QPushButton('Issue / reset token')
        issue.clicked.connect(self.issue_demo)
        newkey = QPushButton('New random key / lab session')
        newkey.clicked.connect(self.rotate_demo)
        issue_buttons.addWidget(issue)
        issue_buttons.addWidget(newkey)
        box.addLayout(issue_buttons)
        layout.addWidget(intro)

        attack = QGroupBox('Step 2 — Forge an elevated role by length extension')
        attack_layout = QVBoxLayout(attack)
        self.attack_suffix = QLineEdit('&role=admin')
        attack_layout.addWidget(QLabel('Chosen suffix (UTF-8):'))
        attack_layout.addWidget(self.attack_suffix)
        forge_button = QPushButton('Build forged token and tag from observed SHA-256 digest')
        forge_button.clicked.connect(self.forge_demo)
        attack_layout.addWidget(forge_button)
        self.attack_bytes = QPlainTextEdit()
        self.attack_bytes.setReadOnly(True)
        self.attack_bytes.setMaximumHeight(85)
        self.attack_bytes.setPlaceholderText('Forged token in hexadecimal (padding is binary).')
        attack_layout.addWidget(QLabel('Forged authorization token, raw hex (copyable):'))
        attack_layout.addWidget(self.attack_bytes)
        self.attack_tag = QLineEdit()
        self.attack_tag.setReadOnly(True)
        attack_layout.addWidget(QLabel('Forged tag (copyable):'))
        attack_layout.addWidget(self.attack_tag)
        helper = QHBoxLayout()
        for caption, getter in (
            ('Copy forged token hex', lambda: self.attack_bytes.toPlainText()),
            ('Copy forged tag', lambda: self.attack_tag.text()),
        ):
            button = QPushButton(caption)
            button.clicked.connect(lambda checked=False, fn=getter: QApplication.clipboard().setText(fn()))
            helper.addWidget(button)
        attack_layout.addLayout(helper)
        layout.addWidget(attack)

        results = QGroupBox('Step 3 — Simulated server: verify both designs')
        result_layout = QVBoxLayout(results)
        check = QPushButton('Validate forged token: SHA256-prefix vs HMAC')
        check.clicked.connect(self.validate_demo)
        result_layout.addWidget(check)
        self.demo_result = QPlainTextEdit()
        self.demo_result.setReadOnly(True)
        self.demo_result.setMaximumHeight(118)
        result_layout.addWidget(self.demo_result)
        reset = QPushButton('Clear attack output / logs in this tab')
        reset.clicked.connect(self.clear_demo)
        result_layout.addWidget(reset)
        layout.addWidget(results)
        layout.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(tab)
        return scroll

    def apply_demo_key(self):
        def work():
            key = self._key(self.demo_key, self.demo_key_mode)
            if len(key) > 256:
                raise ValueError('Lab server key must be at most 256 bytes.')
            self.demo = TokenDemo(key=key)
            self.issue_demo()
            self.note(f'Token demo: custom server key applied ({len(key)} bytes); key contents not logged.')
        self._run(work)

    def issue_demo(self):
        self.demo_issued, vulnerable = self.demo.issue(False)
        _, secure = self.demo.issue(True)
        self.demo_payload.setPlainText(self.demo_issued.decode('utf-8'))
        self.demo_vulnerable_tag.setText(vulnerable)
        self.demo_secure_tag.setText(secure)
        self.clear_demo()
        self.note('Token demo: issued viewer token; no secret logged.')

    def rotate_demo(self):
        self.demo = TokenDemo()
        # Avoid showing a stale custom key that no longer matches server state.
        self.demo_key.clear()
        self.issue_demo()
        self.note('Token demo: generated a random server secret; key contents not displayed.')

    def clear_demo(self):
        self.attack_bytes.clear()
        self.attack_tag.clear()
        self.demo_result.clear()
        self.forged_message = None
        self.forged_tag = None

    def forge_demo(self):
        def work():
            suffix = self.attack_suffix.text().encode('utf-8')
            if not suffix or len(suffix) > 512:
                raise ValueError('Suffix must contain 1..512 UTF-8 bytes.')
            forged, tag, glue = self.demo.attacker_forge(
                self.demo_issued, self.demo_vulnerable_tag.text(),
                self.attack_guess.value(), suffix)
            self.forged_message, self.forged_tag = forged, tag
            self.attack_bytes.setPlainText(forged.hex())
            self.attack_tag.setText(tag)
            self.demo_result.setPlainText(
                f'Guessed secret length: {self.attack_guess.value()} bytes\n'
                f'Glue padding: {len(glue)} bytes (hex: {glue.hex()})\n'
                f'Forged message length: {len(forged)} bytes\n'
                'Ready to submit to both toy verifiers.')
            self.note('Length-extension forgery calculated using digest + key-length guess; '
                      'key not read by attacker.')
        self._run(work)

    def validate_demo(self):
        def work():
            if self.forged_message is None or self.forged_tag is None:
                raise ValueError('First construct a forged token.')
            vulnerable = self.demo.verify(self.forged_message, self.forged_tag, False)
            secure = self.demo.verify(self.forged_message, self.forged_tag, True)
            # Also confirm the secure scheme rejects simply replaying the original tag
            # against modified bytes (a separate contrast to digest continuation).
            original_tag_reuse = self.demo.verify(self.forged_message, self.demo_secure_tag.text(), True)
            self.demo_result.setPlainText(
                'VULNERABLE SHA256(K || M): '
                + ('ACCEPTED' if vulnerable.accepted else 'REJECTED')
                + f'; role={vulnerable.role}; elevated={vulnerable.admin}\n'
                'HMAC-SHA256 with forged prefix-hash tag: '
                + ('ACCEPTED' if secure.accepted else 'REJECTED') + '\n'
                'HMAC-SHA256 with reused genuine HMAC tag: '
                + ('ACCEPTED' if original_tag_reuse.accepted else 'REJECTED') + '\n'
                'Interpretation: the prefix hash leaks the continuation state; '
                'the HMAC tag does not. The toy API also uses unsafe '
                'last-duplicate-field-wins parsing.\n'
                'All activity is local and independent of external websites.')
            self.note('Token demo: naive prefix-hash '+ ('ACCEPTED' if vulnerable.accepted else 'REJECTED')
                      + '; HMAC '+('ACCEPTED' if secure.accepted else 'REJECTED')+'.')
        self._run(work)

    def make_verify_tab(self):
        tab, layout = QWidget(), QVBoxLayout()
        tab.setLayout(layout)
        self.verify_alg = self._algorithm(layout, allow_shake=True)
        self.verify_xof = self._xof_controls(layout, self.verify_alg)
        self.verify_is_hmac = QCheckBox('Verify HMAC (unchecked = plain SHA digest)')
        self.verify_is_hmac.setChecked(True)
        layout.addWidget(self.verify_is_hmac)
        self.verify_is_hmac.toggled.connect(self._sync_verify_modes)
        self.verify_alg.currentTextChanged.connect(self._sync_verify_modes)
        self.verify_key, self.verify_key_mode = self.make_key_controls(layout, 'Verification key (HMAC only)')
        self.verify_in = InputPanel('Message to verify')
        layout.addWidget(self.verify_in)
        expected = QHBoxLayout()
        self.verify_encoding = QComboBox()
        self.verify_encoding.addItems(OUTPUT_MODES)
        self.verify_tag = QLineEdit()
        self.verify_tag.setPlaceholderText('Expected full digest or HMAC tag')
        expected.addWidget(QLabel('Expected encoding:'))
        expected.addWidget(self.verify_encoding)
        expected.addWidget(self.verify_tag, 1)
        layout.addLayout(expected)
        actions = QHBoxLayout()
        paste = QPushButton('Paste expected')
        paste.clicked.connect(lambda: self.verify_tag.setText(QApplication.clipboard().text().strip()))
        clear = QPushButton('Clear expected')
        clear.clicked.connect(self.verify_tag.clear)
        actions.addWidget(paste)
        actions.addWidget(clear)
        layout.addLayout(actions)
        verify = QPushButton('Verify with OpenSSL (constant-time comparison)')
        verify.clicked.connect(self.verify)
        layout.addWidget(verify)
        self.verification_result = QLabel('Verification result: not evaluated')
        self.verification_result.setStyleSheet('font-weight: bold; font-size: 15px;')
        layout.addWidget(self.verification_result)
        layout.addStretch(1)
        self._sync_verify_modes()
        return tab

    def make_test_tab(self):
        tab, layout = QWidget(), QVBoxLayout()
        tab.setLayout(layout)
        intro = QLabel('Compare OpenSSL SHA-2/SHA-3/SHAKE against Python hashlib, '
                       'and HMAC results against Python hmac (messages: empty, abc; HMAC: RFC 4231 key/data).')
        intro.setWordWrap(True)
        layout.addWidget(intro)
        button = QPushButton('Run SHA-2 / SHA-3 / SHAKE / HMAC cross-check tests')
        button.clicked.connect(self.run_tests)
        layout.addWidget(button)
        self.test_results = QPlainTextEdit()
        self.test_results.setReadOnly(True)
        layout.addWidget(self.test_results, 1)
        line = QHBoxLayout()
        copy = QPushButton('Copy test results')
        copy.clicked.connect(lambda: QApplication.clipboard().setText(self.test_results.toPlainText()))
        clear = QPushButton('Clear test results')
        clear.clicked.connect(self.test_results.clear)
        line.addWidget(copy)
        line.addWidget(clear)
        layout.addLayout(line)
        return tab

    def note(self, message: str):
        self.log.appendPlainText(f'[{datetime.now():%H:%M:%S}] {message}')
        self.statusBar().showMessage(message, 8000)

    def _run(self, action):
        try:
            self.engine.executable = self.executable.text().strip() or 'openssl'
            action()
        except (ValueError, OSError, RuntimeError) as exc:
            self.note('ERROR: ' + str(exc))
            QMessageBox.warning(self, 'Operation failed', str(exc))

    def check_openssl(self):
        self._run(lambda: self.note(self.engine.version()))

    def _key(self, value: QLineEdit, mode: QComboBox) -> bytes:
        raw = parse_input(value.text(), mode.currentText())
        if not raw:
            raise ValueError('Enter a non-empty secret key.')
        return raw

    def compute_hash(self):
        def work():
            data, path, size = self.hash_in.value()
            algorithm = self.hash_alg.currentText()
            digest = self.engine.digest(algorithm, data=data, path=path,
                                        xof_bytes=self.hash_xof.value() if algorithm in SHAKE_ALGORITHMS else None)
            self.hash_out.set_bytes(digest)
            self.note(f'HASH {algorithm}: {size} message bytes → {len(digest)} digest bytes; '
                      f'input={"file" if path else self.hash_in.mode.currentText()}.')
        self._run(work)

    def compute_hmac(self):
        def work():
            data, path, size = self.hmac_in.value()
            key = self._key(self.hmac_key, self.hmac_key_mode)
            algorithm = self.hmac_alg.currentText()
            tag = self.engine.digest(algorithm, data=data, path=path, key=key)
            self.hmac_out.set_bytes(tag)
            self.note(f'HMAC {algorithm}: {size} message bytes → {len(tag)} tag bytes; '
                      'key omitted from logs.')
        self._run(work)

    def verify(self):
        def work():
            data, path, size = self.verify_in.value()
            algorithm = self.verify_alg.currentText()
            encoded = self.verify_tag.text().strip()
            try:
                expected = parse_input(encoded, self.verify_encoding.currentText())
            except ValueError as exc:
                raise ValueError('Invalid expected tag/digest: ' + str(exc)) from exc
            key = self._key(self.verify_key, self.verify_key_mode) if self.verify_is_hmac.isChecked() else None
            computed = self.engine.digest(algorithm, data=data, path=path, key=key,
                                          xof_bytes=self.verify_xof.value() if algorithm in SHAKE_ALGORITHMS else None)
            # Full-length comparison only; this laboratory does not implicitly accept truncated tags.
            ok = hmac.compare_digest(computed, expected)
            self.verification_result.setText('Verification result: ' + ('PASS' if ok else 'FAIL'))
            self.verification_result.setStyleSheet('font-weight:bold; font-size:15px; color:' +
                                                    ('#176d32;' if ok else '#a02222;'))
            self.note(f'VERIFY {"HMAC" if key else "HASH"} {algorithm}, {size} bytes: '
                      f'{"PASS" if ok else "FAIL"}; full tag length required.')
        self._run(work)

    def run_tests(self):
        def work():
            results = []
            tests = 0
            failed = 0
            key = bytes.fromhex('0b' * 20)
            for alg in ALGORITHMS:
                name = OPENSSL_NAMES[alg].replace('-', '_')
                try:
                    for message in (b'', b'abc'):
                        expected = hashlib.new(name, message).digest()
                        actual = self.engine.digest(alg, data=message)
                        passed = hmac.compare_digest(expected, actual)
                        tests += 1
                        failed += not passed
                        results.append(f'{"PASS" if passed else "FAIL"} HASH {alg:11s} '
                                       f'input={message!r}')
                    message = b'Hi There'
                    expected = hmac.new(key, message, name).digest()
                    actual = self.engine.digest(alg, data=message, key=key)
                    passed = hmac.compare_digest(expected, actual)
                    tests += 1
                    failed += not passed
                    results.append(f'{"PASS" if passed else "FAIL"} HMAC {alg:11s} '
                                   'RFC 4231-style key/message')
                except Exception as exc:
                    failed += 1
                    results.append(f'ERROR {alg}: {exc}')
            for alg in SHAKE_ALGORITHMS:
                for length in (16, 32, 64, 128):
                    for message in (b'', b'abc'):
                        expected = getattr(hashlib, 'shake_' + alg[-3:])(message).digest(length)
                        actual = self.engine.digest(alg, data=message, xof_bytes=length)
                        passed = hmac.compare_digest(expected, actual)
                        tests += 1
                        failed += not passed
                        results.append(f'{"PASS" if passed else "FAIL"} {alg} '
                                       f'input={message!r}, output={length} bytes')
            results.append(f'\nTOTAL {tests} comparisons, {failed} failures/errors.')
            self.test_results.setPlainText('\n'.join(results))
            self.note(f'Known-answer cross-checks: {tests} comparisons, {failed} failures/errors.')
        self._run(work)

    def save_logs(self):
        path, _ = QFileDialog.getSaveFileName(self, 'Save logs', 'week09_sha_hmac_logs.txt',
                                              'Text files (*.txt)')
        if path:
            try:
                Path(path).write_text(self.log.toPlainText(), encoding='utf-8')
                self.note('Logs saved.')
            except OSError as exc:
                QMessageBox.warning(self, 'Save failed', str(exc))


def main():
    app = QApplication(sys.argv)
    app.setFont(QFont('Arial', 11))
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == '__main__':
    main()
