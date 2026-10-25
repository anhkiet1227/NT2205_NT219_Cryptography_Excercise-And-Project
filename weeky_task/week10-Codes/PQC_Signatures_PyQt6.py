"""Week 10 signature teaching GUI. Requires PyQt6 and OpenSSL >= 3.5 for PQC."""
import base64
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from PyQt6.QtCore import Qt, QSettings
from PyQt6.QtWidgets import (QApplication, QCheckBox, QComboBox, QFileDialog,
    QFormLayout, QGroupBox, QHBoxLayout, QLabel, QLineEdit, QMainWindow,
    QMessageBox, QPushButton, QPlainTextEdit, QTabWidget, QVBoxLayout, QWidget,
    QSpinBox, QFontDialog)

PQC = True
ALGOS = {'ML-DSA-44': ('ML-DSA-44', None), 'ML-DSA-65': ('ML-DSA-65', None), 'ML-DSA-87': ('ML-DSA-87', None), 'SLH-DSA-SHA2-128s': ('SLH-DSA-SHA2-128s', None), 'SLH-DSA-SHA2-128f': ('SLH-DSA-SHA2-128f', None), 'SLH-DSA-SHA2-192s': ('SLH-DSA-SHA2-192s', None), 'SLH-DSA-SHA2-192f': ('SLH-DSA-SHA2-192f', None), 'SLH-DSA-SHA2-256s': ('SLH-DSA-SHA2-256s', None), 'SLH-DSA-SHA2-256f': ('SLH-DSA-SHA2-256f', None), 'SLH-DSA-SHAKE-128s': ('SLH-DSA-SHAKE-128s', None), 'SLH-DSA-SHAKE-128f': ('SLH-DSA-SHAKE-128f', None), 'SLH-DSA-SHAKE-192s': ('SLH-DSA-SHAKE-192s', None), 'SLH-DSA-SHAKE-192f': ('SLH-DSA-SHAKE-192f', None), 'SLH-DSA-SHAKE-256s': ('SLH-DSA-SHAKE-256s', None), 'SLH-DSA-SHAKE-256f': ('SLH-DSA-SHAKE-256f', None)}

class OpenSSLError(Exception):
    pass

# Each program saves its configuration independently. OPENSSL_BIN may also
# be set externally, but the saved GUI selection takes precedence.
SETTINGS = QSettings('NT2205-Cryptography', 'Week10-PQC' if PQC else 'Week10-Classical')

def openssl_path():
    value = str(SETTINGS.value('openssl_binary', '') or '').strip()
    candidate = value or os.environ.get('OPENSSL_BIN', 'openssl')
    if Path(candidate).is_file():
        return str(Path(candidate).resolve())
    found = shutil.which(candidate)
    if not found:
        raise OpenSSLError(f'OpenSSL executable not found: {candidate}. Configure it in tab 1.')
    return found

def openssl_env():
    env = os.environ.copy()
    modules = str(SETTINGS.value('openssl_modules', '') or '').strip()
    if modules:
        if not Path(modules).is_dir():
            raise OpenSSLError(f'Provider module directory does not exist: {modules}')
        env['OPENSSL_MODULES'] = modules
    return env

def run(args):
    proc = subprocess.run([openssl_path(), *args], capture_output=True,
                          timeout=180, env=openssl_env())
    if proc.returncode:
        err = proc.stderr.decode('utf-8', 'replace').strip()
        raise OpenSSLError(err or f'OpenSSL failed with return code {proc.returncode}')
    return proc.stdout.decode('utf-8', 'replace').strip()

def openssl_version():
    s = run(['version'])
    nums = re.search(r'OpenSSL\s+(\d+)\.(\d+)', s)
    if PQC and (not nums or tuple(map(int, nums.groups())) < (3, 5)):
        raise OpenSSLError('OpenSSL 3.5+ required for native ML-DSA and SLH-DSA.')
    return s

def new_key(algorithm, fmt, private_path, public_path):
    if fmt not in ('PEM','DER'): raise ValueError('Invalid key format')
    typ, opt = ALGOS[algorithm]
    with tempfile.TemporaryDirectory() as d:
        privpem=str(Path(d)/'private.pem')
        cmd=['genpkey','-algorithm',typ]
        if opt: cmd += ['-pkeyopt',opt]
        cmd += ['-out',privpem]
        run(cmd)
        # PKCS#8 private keys; SubjectPublicKeyInfo public keys.
        run(['pkey','-in',privpem,'-outform',fmt,'-out',private_path])
        run(['pkey','-in',privpem,'-pubout','-outform',fmt,'-out',public_path])
    if os.name != 'nt':
        os.chmod(private_path,0o600)

def convert_key(source, target, is_public, tofmt):
    args=['pkey','-in',source]
    if is_public:args+=['-pubin','-pubout']
    args+=['-outform',tofmt,'-out',target]
    if source.lower().endswith('.der'):args+=['-inform','DER']
    run(args)

def sig_command(operation,algorithm,key_path,msg_path,sig_path,fmt,digest,context):
    typ,_=ALGOS[algorithm]
    cmd=['pkeyutl','-'+operation,'-inkey',key_path]
    if Path(key_path).read_bytes()[:64].lstrip()[:11]!=b'-----BEGIN ':
        cmd+=['-keyform','DER']
    if operation=='verify': cmd+=['-pubin']
    cmd+=['-in',msg_path]
    if operation=='sign':cmd+=['-out',sig_path]
    else:cmd+=['-sigfile',sig_path]
    if PQC:
        if typ.startswith('ML-DSA') and context:
            if len(context.encode('utf-8'))>255:
                raise ValueError('ML-DSA context must be <= 255 UTF-8 bytes')
            if ':' in context:raise ValueError('Context cannot contain colon in CLI pkeyopt notation')
            cmd+=['-pkeyopt','context-string:'+context]
        # No external digest for pure ML-DSA / SLH-DSA.
    elif typ not in ('ED25519','ED448'):
        cmd+=['-rawin','-digest',digest]
        if algorithm.startswith('RSA-PSS'):
            cmd+=['-pkeyopt','rsa_padding_mode:pss','-pkeyopt','rsa_pss_saltlen:digest']
        elif algorithm.startswith('RSA-PKCS1'):
            cmd+=['-pkeyopt','rsa_padding_mode:pkcs1']
    else:
        cmd+=['-rawin']
    return cmd

def process_signature(op,algo,key,message,signature,fmt,digest,context):
    with tempfile.TemporaryDirectory() as d:
        mp=str(Path(d)/'message.bin');sp=str(Path(d)/'signature.bin')
        Path(mp).write_bytes(message)
        if op=='verify':Path(sp).write_bytes(signature)
        cmd=sig_command(op,algo,key,mp,sp,fmt,digest,context)
        try:
            feedback=run(cmd)
            return Path(sp).read_bytes() if op=='sign' else (True,feedback)
        except OpenSSLError as exc:
            if op=='verify' and ('Signature Verification Failure' in str(exc) or 'bad signature' in str(exc).lower() or 'provider signature failure' in str(exc).lower() or 'signature verification failed' in str(exc).lower()):
                return (False,str(exc))
            raise

def encode_sig(s, fmt):
    if fmt=='Hex':return s.hex()
    if fmt=='Base64':return base64.b64encode(s).decode('ascii')
    raise ValueError('Signature text format must be Hex or Base64')

def decode_sig(s,fmt):
    if fmt=='Hex': return bytes.fromhex(''.join(s.split()))
    if fmt=='Base64': return base64.b64decode(''.join(s.split()),validate=True)
    raise ValueError('Signature text format must be Hex or Base64')

class Window(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('Week 10 — '+('Post-Quantum' if PQC else 'Classical')+' Digital Signatures (OpenSSL)')
        self.resize(1060,800)
        self.private='';self.public='';self.message_file='';self.signature_file=''
        root=QWidget();layout=QVBoxLayout(root)
        toolbar=QHBoxLayout()
        toolbar.addWidget(QLabel('Algorithm:'))
        self.algo=QComboBox();self.algo.addItems(ALGOS.keys());toolbar.addWidget(self.algo,3)
        toolbar.addWidget(QLabel('Key format:'))
        self.keyfmt=QComboBox();self.keyfmt.addItems(['PEM','DER']);toolbar.addWidget(self.keyfmt)
        if PQC:
            toolbar.addWidget(QLabel('ML-DSA context:'))
            self.context=QLineEdit();self.context.setPlaceholderText('optional, 0..255 UTF-8 bytes')
            toolbar.addWidget(self.context,2)
        else:
            toolbar.addWidget(QLabel('Hash:'))
            self.hash=QComboBox();self.hash.addItems(['sha256','sha384','sha512'])
            toolbar.addWidget(self.hash)
        layout.addLayout(toolbar)
        self.tabs=QTabWidget();layout.addWidget(self.tabs)
        self.tabs.addTab(self.build_settings(),'1. Configuration')
        self.tabs.addTab(self.build_keys(),'2. Keys')
        self.tabs.addTab(self.build_private_inspector(),'3. Private Key Inspector')
        self.tabs.addTab(self.build_sign(),'4. Sign')
        self.tabs.addTab(self.build_verify(),'5. Verify')
        self.tabs.addTab(self.build_help(),'6. Guide / Logs')
        self.logbox=QPlainTextEdit();self.logbox.setReadOnly(True);self.logbox.setMaximumHeight(95)
        layout.addWidget(self.logbox)
        self.setCentralWidget(root)
        self.priv.textChanged.connect(lambda value: self.update_default_key(self.sign_priv, value))
        self.pub.textChanged.connect(lambda value: self.update_default_key(self.verify_pub, value))
        self.algo.currentTextChanged.connect(self.on_algorithm)
        self.on_algorithm()
        self.apply_font_size(int(SETTINGS.value('font_size', 14)))
        try:self.log('Backend: '+openssl_version())
        except Exception as e:self.log(str(e))

    def update_default_key(self, target, value):
        # Keep independently selected paths; otherwise fill an empty operation input.
        if not target.text().strip():target.setText(value)

    def build_settings(self):
        tab = QWidget()
        outer = QVBoxLayout(tab)
        form = QFormLayout()
        self.ssl_binary = QLineEdit(str(SETTINGS.value('openssl_binary', '') or ''))
        self.ssl_binary.setPlaceholderText('Path to openssl.exe (Windows) or openssl (Linux); blank = PATH')
        choose = QPushButton('Browse executable…')
        choose.clicked.connect(self.pick_openssl)
        row = QHBoxLayout(); row.addWidget(self.ssl_binary, 5); row.addWidget(choose)
        form.addRow('OpenSSL executable:', self.as_widget(row))
        self.ssl_modules = QLineEdit(str(SETTINGS.value('openssl_modules', '') or ''))
        self.ssl_modules.setPlaceholderText('Optional OPENSSL_MODULES provider directory')
        choose_dir = QPushButton('Browse directory…')
        choose_dir.clicked.connect(self.pick_modules)
        row = QHBoxLayout(); row.addWidget(self.ssl_modules, 5); row.addWidget(choose_dir)
        form.addRow('Provider libraries:', self.as_widget(row))
        self.font_size = QSpinBox()
        self.font_size.setRange(9, 30)
        self.font_size.setSuffix(' pt')
        self.font_size.setValue(int(SETTINGS.value('font_size', 14)))
        self.font_size.valueChanged.connect(self.apply_font_size)
        form.addRow('Application font size:', self.font_size)
        outer.addLayout(form)
        buttons = QHBoxLayout()
        save_btn = QPushButton('Save configuration')
        save_btn.clicked.connect(self.save_settings)
        test_btn = QPushButton('Test OpenSSL and providers')
        test_btn.clicked.connect(self.test_openssl)
        reset_btn = QPushButton('Restore OpenSSL from PATH')
        reset_btn.clicked.connect(self.reset_openssl)
        for btn in (save_btn, test_btn, reset_btn): buttons.addWidget(btn)
        outer.addLayout(buttons)
        self.ssl_status = QPlainTextEdit()
        self.ssl_status.setReadOnly(True)
        self.ssl_status.setPlaceholderText('OpenSSL version, executable location, provider list and algorithm check appear here.')
        outer.addWidget(self.ssl_status)
        note = QLabel('The selected executable and provider directory are used for all key-generation, '
                      'signing and verification operations. Settings persist between launches. '
                      'For native PQC use OpenSSL 3.5 or later.')
        note.setWordWrap(True)
        outer.addWidget(note)
        return tab

    def as_widget(self, layout):
        widget = QWidget(); widget.setLayout(layout); return widget

    def pick_openssl(self):
        file, _ = QFileDialog.getOpenFileName(self, 'Select OpenSSL executable',
                                              self.ssl_binary.text().strip() or '',
                                              'Executables (*.exe);;All files (*)')
        if file: self.ssl_binary.setText(file)

    def pick_modules(self):
        folder = QFileDialog.getExistingDirectory(self, 'Select OpenSSL provider module directory',
                                                   self.ssl_modules.text().strip() or '')
        if folder: self.ssl_modules.setText(folder)

    def apply_font_size(self, size):
        font = QApplication.instance().font()
        font.setPointSize(int(size))
        QApplication.instance().setFont(font)
        # Child controls typically inherit the application font automatically.
        SETTINGS.setValue('font_size', int(size))

    def save_settings(self):
        binary = self.ssl_binary.text().strip()
        modules = self.ssl_modules.text().strip()
        if binary and not (Path(binary).is_file() or shutil.which(binary)):
            self.alert('Configuration error', 'OpenSSL executable not found: ' + binary)
            return False
        if modules and not Path(modules).is_dir():
            self.alert('Configuration error', 'Provider directory not found: ' + modules)
            return False
        SETTINGS.setValue('openssl_binary', binary)
        SETTINGS.setValue('openssl_modules', modules)
        SETTINGS.setValue('font_size', self.font_size.value())
        SETTINGS.sync()
        self.log('OpenSSL configuration saved')
        return True

    def reset_openssl(self):
        self.ssl_binary.clear()
        self.ssl_modules.clear()
        self.save_settings()

    def test_openssl(self):
        if not self.save_settings(): return
        try:
            version = openssl_version()
            providers = run(['list', '-providers'])
            names = run(['list', '-signature-algorithms'])
            expected = ('ML-DSA-44', 'SLH-DSA-SHA2-128s') if PQC else ('RSA', 'ED25519')
            missing = [name for name in expected if name.lower() not in names.lower()]
            result = ('Executable: ' + openssl_path() + '\n' +
                      'Version: ' + version + '\n\nProviders:\n' + providers +
                      '\n\nAlgorithm detection: ' +
                      ('OK' if not missing else 'Missing: ' + ', '.join(missing)))
            self.ssl_status.setPlainText(result)
            self.log('OpenSSL test completed' + (' with missing algorithms' if missing else ' successfully'))
        except Exception as exc:
            self.ssl_status.setPlainText('OpenSSL test failed: ' + str(exc))
            self.log('OpenSSL test failed: ' + str(exc))

    def rowpath(self,text,browse):
        line=QLineEdit();line.setPlaceholderText(text)
        button=QPushButton('Browse…');button.clicked.connect(lambda:browse(line))
        box=QHBoxLayout();box.addWidget(line,5);box.addWidget(button)
        widget=QWidget();widget.setLayout(box)
        return widget,line

    def browse_open(self,line):
        p,_=QFileDialog.getOpenFileName(self,'Select file')
        if p:line.setText(p)
    def browse_save(self,line):
        p,_=QFileDialog.getSaveFileName(self,'Choose output')
        if p:line.setText(p)

    def build_keys(self):
        tab=QWidget();v=QVBoxLayout(tab);form=QFormLayout()
        w,self.priv= self.rowpath('Private key path (.pem / .der)',self.browse_save)
        form.addRow('Private key:',w)
        w,self.pub=self.rowpath('Public key path (.pem / .der)',self.browse_save)
        form.addRow('Public key:',w);v.addLayout(form)
        bar=QHBoxLayout()
        for title,fn in [('Generate key pair',self.generate),('Load private key',lambda:self.browse_open(self.priv)),('Load public key',lambda:self.browse_open(self.pub)),('Inspect public key',self.inspect)]:
            b=QPushButton(title);b.clicked.connect(fn);bar.addWidget(b)
        v.addLayout(bar)
        self.key_detail=QPlainTextEdit();self.key_detail.setReadOnly(True);v.addWidget(self.key_detail)
        v.addWidget(QLabel('Private keys are saved unencrypted for controlled classroom use. Protect them and do not use production secrets.'))
        return tab

    def build_private_inspector(self):
        tab = QWidget(); outer = QVBoxLayout(tab)
        form = QFormLayout()
        row = QHBoxLayout()
        self.inspect_priv_path = QLineEdit()
        self.inspect_priv_path.setPlaceholderText('Private key to inspect: PEM or binary DER')
        browse = QPushButton('Browse…')
        browse.clicked.connect(lambda: self.browse_open(self.inspect_priv_path))
        fromkeys = QPushButton('Use key from Keys tab')
        fromkeys.clicked.connect(lambda: self.inspect_priv_path.setText(self.priv.text()))
        row.addWidget(self.inspect_priv_path, 4)
        row.addWidget(browse); row.addWidget(fromkeys)
        form.addRow('Private key:', self.as_widget(row))
        self.inspect_inform = QComboBox()
        self.inspect_inform.addItems(['Auto (extension/header)', 'PEM', 'DER'])
        form.addRow('Input encoding:', self.inspect_inform)
        outer.addLayout(form)
        self.reveal_secret = QCheckBox('Reveal private parameters with Inspect key (legacy control)')
        self.reveal_secret.setChecked(False)
        outer.addWidget(self.reveal_secret)
        buttons = QHBoxLayout()
        for label, callback in (
            ('Inspect PUBLIC', self.inspect_public_explicit),
            ('Inspect PRIVATE (sensitive)', self.inspect_secret_explicit),
            ('Inspect ASN.1 layout', self.inspect_private_asn1),
            ('Clear inspection', self.clear_private_inspection),
        ):
            button = QPushButton(label); button.clicked.connect(callback)
            buttons.addWidget(button)
        outer.addLayout(buttons)
        self.private_detail = QPlainTextEdit(); self.private_detail.setReadOnly(True)
        self.private_detail.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.private_detail.setPlaceholderText('Choose Inspect PUBLIC or Inspect PRIVATE (sensitive).\nPRIVATE displays secret fields after explicit confirmation.')
        outer.addWidget(self.private_detail)
        explanation = QLabel(
            'Classical RSA: n, e, d, p, q, CRT exponents/coefficient; EC: private scalar and public point; '
            'EdDSA: private seed and public key. PQC: OpenSSL may expose seed, expanded private material, '
            'and public key bytes depending on algorithm/provider. PKCS#8 ASN.1 framing is not the complete '
            'mathematical structure of a PQC algorithm. NEVER inspect production private keys in class.')
        explanation.setWordWrap(True); outer.addWidget(explanation)
        self.inspect_priv_path.textChanged.connect(self.clear_private_inspection)
        self.inspect_inform.currentIndexChanged.connect(self.clear_private_inspection)
        return tab

    def clear_private_inspection(self, *unused):
        self.private_detail.clear()
        self.reveal_secret.setChecked(False)

    def private_key_args(self):
        path = self.inspect_priv_path.text().strip()
        if not path or not Path(path).is_file():
            raise ValueError('Choose an existing PEM or DER private key')
        mode = self.inspect_inform.currentText()
        if mode.startswith('Auto'):
            head = Path(path).read_bytes()[:64]
            fmt = 'PEM' if head.lstrip().startswith(b'-----BEGIN ') else 'DER'
        else:
            fmt = mode
        return path, fmt

    def confirm_secret_display(self):
        if not self.reveal_secret.isChecked():
            return False
        reply = QMessageBox.warning(
            self, 'Reveal sensitive private-key material?',
            'This will display cryptographic secrets on screen.\n'
            'Only continue with disposable classroom keys.\n'
            'Do not screenshot, share, or log this output.',
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if reply != QMessageBox.StandardButton.Yes:
            self.reveal_secret.setChecked(False)
            return False
        return True

    def inspect_public_explicit(self):
        self.reveal_secret.setChecked(False)
        self.inspect_private()

    def inspect_secret_explicit(self):
        self.reveal_secret.setChecked(True)
        self.inspect_private()

    def inspect_private(self):
        try:
            path, fmt = self.private_key_args()
            reveal = self.confirm_secret_display()
            args = ['pkey', '-in', path, '-inform', fmt,
                    '-text' if reveal else '-text_pub', '-noout']
            output = run(args)
            # Fail closed: do not label a public-only or provider-truncated dump as a secret view.
            if reveal and not any(x in output.lower() for x in ('priv:', 'private-exponent:', 'privatekey:', 'private-key:', 'seed:')):
                raise OpenSSLError('OpenSSL provider did not expose private material via -text. No private fields displayed.')
            stat = Path(path).stat()
            title = (f'PRIVATE KEY INSPECTION — {"SECRET VIEW" if reveal else "PUBLIC-ONLY VIEW"}\n'
                     f'File: {Path(path).name}\nEncoding: {fmt}\n'
                     f'File size: {stat.st_size:,} bytes\n'
                     f'OpenSSL: {openssl_version()}\n' + '=' * 66 + '\n')
            self.private_detail.setPlainText(title + output)
            self.log('Private key inspected (' + ('secret view' if reveal else 'public-only view') + ')')
        except Exception as exc:
            self.private_detail.clear()
            self.alert('Private key inspection failed', exc)

    def inspect_private_asn1(self):
        try:
            path, fmt = self.private_key_args()
            if self.reveal_secret.isChecked():
                # ASN.1 inspection never needs a secret-parameter dump.
                self.reveal_secret.setChecked(False)
            cmd = ['asn1parse', '-in', path, '-inform', fmt, '-i']
            output = run(cmd)
            self.private_detail.setPlainText(
                'ASN.1 STRUCTURAL VIEW (no -dump/-dstrparse)\n'
                'ASN.1 structure shows container fields and lengths, not all internal key mathematics.\n'
                'Warning: offsets, ASN.1 object IDs and encoding lengths may still reveal metadata.\n'
                + '=' * 66 + '\n' + output)
            self.log('Inspected private-key ASN.1 structure')
        except Exception as exc:
            self.private_detail.clear()
            self.alert('ASN.1 inspection failed', exc)

    def build_msg(self, prefix):
        box=QGroupBox('Message input');v=QVBoxLayout(box)
        row=QHBoxLayout()
        mode=QComboBox();mode.addItems(['UTF-8 text','File (binary)']);setattr(self, prefix+'_mode', mode)
        row.addWidget(QLabel('Input mode:'));row.addWidget(mode)
        msg_path=QLineEdit();msg_path.setPlaceholderText('Select a binary message file');setattr(self,prefix+'_msg_path',msg_path)
        b=QPushButton('Browse…');b.clicked.connect(lambda:self.browse_open(msg_path))
        row.addWidget(msg_path,3);row.addWidget(b);v.addLayout(row)
        msg_text=QPlainTextEdit();msg_text.setPlaceholderText('Type the exact UTF-8 message here');setattr(self,prefix+'_msg_text',msg_text);v.addWidget(msg_text)
        mode.currentTextChanged.connect(lambda value: (msg_path.setEnabled(value.startswith('File')), b.setEnabled(value.startswith('File')), msg_text.setEnabled(not value.startswith('File'))))
        msg_path.setEnabled(False);b.setEnabled(False)
        return box

    def make_key_input(self, title, placeholder, source_widget):
        group=QGroupBox(title);form=QFormLayout(group)
        line=QLineEdit();line.setPlaceholderText(placeholder)
        browse=QPushButton('Browse…');browse.clicked.connect(lambda:self.browse_open(line))
        use=QPushButton('Use key from Keys tab');use.clicked.connect(lambda:line.setText(source_widget.text()))
        row=QHBoxLayout();row.addWidget(line,4);row.addWidget(browse);row.addWidget(use)
        form.addRow('Key file:',self.as_widget(row))
        hint=QLabel('Input: PEM or binary DER (automatically detected from file content)')
        hint.setWordWrap(True);form.addRow(hint)
        return group,line

    def build_sign(self):
        tab=QWidget();v=QVBoxLayout(tab)
        v.addWidget(QLabel('SIGNATURE = Sign(message, PRIVATE KEY; algorithm/options)'))
        key,self.sign_priv=self.make_key_input('Input 1 — private signing key',
                                'Choose private key (.pem or .der)',self.priv)
        v.addWidget(key)
        v.addWidget(self.build_msg('sign'))
        row=QHBoxLayout();row.addWidget(QLabel('Signature output encoding:'))
        self.sigfmt=QComboBox();self.sigfmt.addItems(['Base64','Hex']);row.addWidget(self.sigfmt)
        b=QPushButton('Sign(message, private key)');b.clicked.connect(self.sign);row.addWidget(b)
        b=QPushButton('Save signature (binary)');b.clicked.connect(self.save_signature);row.addWidget(b)
        v.addLayout(row)
        self.sigtext=QPlainTextEdit();self.sigtext.setPlaceholderText('Output: signature in Base64 or Hex');v.addWidget(self.sigtext)
        return tab

    def build_verify(self):
        tab=QWidget();v=QVBoxLayout(tab)
        v.addWidget(QLabel('VALID / INVALID = Verify(message, signature, PUBLIC KEY; algorithm/options)'))
        key,self.verify_pub=self.make_key_input('Input 1 — public verification key',
                                'Choose public key (.pem or .der)',self.pub)
        v.addWidget(key)
        v.addWidget(self.build_msg('verify'))
        group=QGroupBox('Input 3 — signature');sv=QVBoxLayout(group)
        row=QHBoxLayout()
        self.verifyfmt=QComboBox();self.verifyfmt.addItems(['Base64','Hex']);row.addWidget(QLabel('Encoding:'));row.addWidget(self.verifyfmt)
        b=QPushButton('Copy signature from Sign');b.clicked.connect(self.copy_signature);row.addWidget(b)
        b=QPushButton('Load binary signature');b.clicked.connect(self.load_signature);row.addWidget(b)
        row.addStretch(1);sv.addLayout(row)
        self.verifysig=QPlainTextEdit();self.verifysig.setPlaceholderText('Paste a Base64/Hex signature or load a .sig binary file');sv.addWidget(self.verifysig)
        v.addWidget(group)
        b=QPushButton('Verify(message, signature, public key)');b.clicked.connect(self.verify);v.addWidget(b)
        self.verdict=QLabel('NOT VERIFIED');self.verdict.setStyleSheet('font-weight: bold');v.addWidget(self.verdict)
        note=QLabel('To demonstrate a forgery failure: change a byte in the Verify message, substitute a different public key, or modify the signature.')
        note.setWordWrap(True);v.addWidget(note)
        return tab

    def build_help(self):
        tab=QWidget();v=QVBoxLayout(tab)
        text=QPlainTextEdit();text.setReadOnly(True)
        text.setPlainText("""1. Select algorithm and PEM or DER, then generate private/public keys.\n2. In Sign, select PRIVATE KEY and MESSAGE separately, then Sign.\n3. Save the signature in raw binary, or copy its Base64/Hex encoding.\n4. In Verify, select PUBLIC KEY, MESSAGE, and SIGNATURE separately. Then Verify.\n5. Modify the message or signature to observe an INVALID result.\n\nThe Configuration tab selects the OpenSSL executable, provider libraries and application font size.\nThe Private Key Inspector tab defaults to a public-only view; reveal secrets only for disposable classroom keys.\nThe key format dropdown controls generation. Existing key files are read by extension: .der for DER, otherwise PEM.\nUse .pem or .der extensions as appropriate. No private keys are printed in logs.\nAll crypto operations are delegated to the OpenSSL executable (OPENSSL_BIN).\nPQC requires OpenSSL >= 3.5 with the default provider.\nContext, if provided, must match on ML-DSA sign and verify.\nAlgorithms must match the keys selected.\nNo certificates, CA trust or revocation are handled here: those belong to Week 11.""")
        v.addWidget(text);return tab

    def on_algorithm(self):
        name=self.algo.currentText()
        if not PQC:
            self.hash.setEnabled(not name.startswith('Ed'))
        else:
            self.context.setEnabled(name.startswith('ML-DSA'))

    def log(self,s):self.logbox.appendPlainText(s)
    def alert(self,title,exc):
        self.log(title+': '+str(exc));QMessageBox.warning(self,title,str(exc))
    def generate(self):
        try:
            typ=self.algo.currentText();fmt=self.keyfmt.currentText()
            ext='.pem' if fmt=='PEM' else '.der'
            private=self.priv.text().strip();public=self.pub.text().strip()
            if not private or not public:
                directory=QFileDialog.getExistingDirectory(self,'Choose key output directory')
                if not directory:return
                stem=typ.lower().replace('/','-').replace(' ','_')
                private=str(Path(directory)/(stem+'_private'+ext))
                public=str(Path(directory)/(stem+'_public'+ext))
                self.priv.setText(private);self.pub.setText(public)
            if Path(private).resolve()==Path(public).resolve():raise ValueError('Private and public key output paths must differ')
            if any(Path(f).exists() for f in (private,public)):
                if QMessageBox.question(self,'Overwrite existing key(s)?','Overwrite selected key files?')!=QMessageBox.StandardButton.Yes:return
            new_key(typ,fmt,private,public)
            self.sign_priv.setText(private);self.verify_pub.setText(public)
            self.log(f'Generated {typ}: {fmt} private/public keys')
            self.inspect()
        except Exception as e:self.alert('Key generation failed',e)
    def inspect(self):
        try:
            p=self.pub.text().strip()
            if not p or not Path(p).is_file():raise ValueError('Select an existing public key')
            args=['pkey','-pubin','-in',p,'-text','-noout']
            if p.lower().endswith('.der'):args+=['-inform','DER']
            out=run(args)
            self.key_detail.setPlainText(out[:5000]);self.log('Public key inspected')
        except Exception as e:self.alert('Inspect public key failed',e)
    def get_message(self, prefix):
        mode=getattr(self,prefix+'_mode')
        if mode.currentText().startswith('File'):
            p=getattr(self,prefix+'_msg_path').text().strip()
            if not p or not Path(p).is_file():raise ValueError('Choose an existing message file in the '+prefix.title()+' tab')
            return Path(p).read_bytes()
        return getattr(self,prefix+'_msg_text').toPlainText().encode('utf-8')
    def digest(self):return 'sha256' if PQC else self.hash.currentText()
    def ctx(self):return self.context.text() if PQC and self.context.isEnabled() else ''
    def sign(self):
        try:
            p=self.sign_priv.text().strip()
            if not p or not Path(p).is_file():raise ValueError('Choose a valid private key in the Sign tab')
            sig=process_signature('sign',self.algo.currentText(),p,self.get_message('sign'),None,
                                  self.keyfmt.currentText(),self.digest(),self.ctx())
            self.lastsig=sig;self.sigtext.setPlainText(encode_sig(sig,self.sigfmt.currentText()))
            self.log(f'SIGNED {self.algo.currentText()}: {len(sig)} signature bytes')
        except Exception as e:self.alert('Signing failed',e)
    def save_signature(self):
        try:
            if not hasattr(self,'lastsig'):raise ValueError('Generate a signature first')
            path,_=QFileDialog.getSaveFileName(self,'Save binary signature','','Signature (*.sig);;All files (*)')
            if path:Path(path).write_bytes(self.lastsig);self.log('Saved binary signature')
        except Exception as e:self.alert('Save failed',e)
    def copy_signature(self):
        try:
            if not hasattr(self,'lastsig'):raise ValueError('Generate a signature first')
            self.verifysig.setPlainText(encode_sig(self.lastsig,self.verifyfmt.currentText()))
            self.verify_mode.setCurrentText(self.sign_mode.currentText())
            self.verify_msg_text.setPlainText(self.sign_msg_text.toPlainText())
            self.verify_msg_path.setText(self.sign_msg_path.text())
        except Exception as e:self.alert('Copy failed',e)
    def load_signature(self):
        try:
            p,_=QFileDialog.getOpenFileName(self,'Load raw binary signature')
            if p:self.verifysig.setPlainText(encode_sig(Path(p).read_bytes(),self.verifyfmt.currentText()))
        except Exception as e:self.alert('Load failed',e)
    def verify(self):
        try:
            p=self.verify_pub.text().strip()
            if not p or not Path(p).is_file():raise ValueError('Choose an existing public key in the Verify tab')
            sig=decode_sig(self.verifysig.toPlainText(),self.verifyfmt.currentText())
            valid,detail=process_signature('verify',self.algo.currentText(),p,self.get_message('verify'),sig,
                self.keyfmt.currentText(),self.digest(),self.ctx())
            self.verdict.setText('VALID SIGNATURE' if valid else 'INVALID SIGNATURE')
            self.verdict.setStyleSheet('font-weight: bold; color: '+('green' if valid else 'red'))
            self.log('Verification: '+('VALID' if valid else 'INVALID')+' — '+detail[:180])
        except Exception as e:
            self.verdict.setText('VERIFICATION ERROR')
            self.alert('Verification error',e)

if __name__=='__main__':
    app=QApplication(sys.argv)
    app.setStyle('Fusion')
    window=Window();window.show()
    sys.exit(app.exec())
