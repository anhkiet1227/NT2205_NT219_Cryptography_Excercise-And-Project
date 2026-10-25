#!/usr/bin/env python3
import base64
from pathlib import Path


def xor_bytes(a: bytes, b: bytes) -> bytes:
  """XOR hai chuỗi bytes theo độ dài ngắn hơn."""
  return bytes(x ^ y for x, y in zip(a, b))


def recover_keystream(p1: bytes, c1: bytes) -> bytes:
  """Tính Z = P1 XOR C1."""
  length = min(len(p1), len(c1))
  return xor_bytes(p1[:length], c1[:length])


def recover_plaintext(c: bytes, z: bytes) -> bytes:
  """Tính P = C XOR Z."""
  length = min(len(c), len(z))
  return xor_bytes(c[:length], z[:length])


def parse_spec(spec: str) -> bytes:
  """Phân tích các dạng prefix: text:..., hex:..., base64:..., file:..."""
  spec = spec.strip()
  if spec.startswith('text:'):
    return spec[5:].encode('utf-8')
  elif spec.startswith('hex:'):
    return bytes.fromhex(spec[4:].strip())
  elif spec.startswith('base64:'):
    return base64.b64decode(spec[7:].strip())
  elif spec.startswith('file:'):
    path = Path(spec[5:].strip())
    return path.read_bytes()
  else:
    # Mặc định coi như đường dẫn file nếu tồn tại, ngược lại coi là text thô
    p = Path(spec)
    if p.exists() and p.is_file():
      return p.read_bytes()
    return spec.encode('utf-8')


def prompt_spec(label: str) -> str:
  """Hỗ trợ prompt nhập liệu dạng tương tác."""
  val = input(f'{label} [text:... | hex:... | base64:... | file:...]: ').strip()
  return val


def save_bytes(path_str: str, data: bytes) -> Path:
  """Ghi dữ liệu nhị phân ra file."""
  p = Path(path_str)
  p.parent.mkdir(parents=True, exist_ok=True)
  p.write_bytes(data)
  return p


def write_target_output(
    data: bytes, idx: int, mode: str = 'text', outdir: str = None
) -> str:
  """Xuất dữ liệu bản rõ khôi phục được theo các định dạng text/hex/base64/file."""
  mode = (mode or 'text').lower()
  if mode == 'hex':
    return f'P{idx}(hex) = {data.hex()}'
  elif mode == 'base64':
    return f'P{idx}(b64) = {base64.b64encode(data).decode("ascii")}'
  elif mode == 'file':
    out_path = Path(outdir or '.') / f'recovered_P{idx}.bin'
    save_bytes(out_path, data)
    return f'P{idx} saved to file: {out_path.resolve()}'
  else:  # text (best effort)
    try:
      text = data.decode('utf-8')
      return f'P{idx}(text) = {text}'
    except UnicodeDecodeError:
      # Nếu chứa byte nhị phân không in được (như ảnh, pdf), fallback về preview hex
      return f'P{idx}(binary preview) = {data[:64].hex()}... (total {len(data)} bytes)'