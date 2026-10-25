"""
LAB: CBC Bit-Flipping Attack (chỉ dùng cho mục đích học tập / nghiên cứu bảo mật)
----------------------------------------------------------------------------
Minh họa tính "malleable" (dễ bị sửa đổi) của chế độ CBC:
Attacker KHÔNG cần biết key nhưng vẫn có thể khiến bản rõ (plaintext) sau khi
giải mã đổi thành giá trị mong muốn ở MỘT block, với cái giá là block đứng
trước nó (trong ciphertext) sẽ bị hỏng khi giải mã.

Công thức cốt lõi:
    P[i]        = D(K, C[i]) XOR C[i-1]
    P[i]_moi    = D(K, C[i]) XOR C[i-1]_moi
    =>  C[i-1]_moi = C[i-1] XOR P[i] XOR P[i]_moi_mongmuon

Yêu cầu: pip install pycryptodome
"""

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import os

BLOCK_SIZE = AES.block_size  # 16 bytes


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


class Server:
    """Mô phỏng server có key bí mật, chỉ expose encrypt/decrypt."""

    def __init__(self):
        self.key = os.urandom(16)

    def encrypt(self, plaintext: bytes) -> bytes:
        iv = os.urandom(BLOCK_SIZE)
        cipher = AES.new(self.key, AES.MODE_CBC, iv)
        ct = cipher.encrypt(pad(plaintext, BLOCK_SIZE))
        return iv + ct  # gửi IV kèm ciphertext (cách làm phổ biến)

    def decrypt_raw(self, data: bytes) -> bytes:
        """Giải mã KHÔNG unpad, để dễ quan sát block bị hỏng khi tấn công."""
        iv, ct = data[:BLOCK_SIZE], data[BLOCK_SIZE:]
        cipher = AES.new(self.key, AES.MODE_CBC, iv)
        return cipher.decrypt(ct)

    def decrypt_and_check(self, data: bytes) -> bytes:
        """Giải mã có unpad — sẽ raise lỗi nếu padding bị nát (do bit-flip)."""
        iv, ct = data[:BLOCK_SIZE], data[BLOCK_SIZE:]
        cipher = AES.new(self.key, AES.MODE_CBC, iv)
        return unpad(cipher.decrypt(ct), BLOCK_SIZE)


def bit_flip_attack(ciphertext_with_iv: bytes, block_index: int,
                     known_plaintext_block: bytes,
                     desired_plaintext_block: bytes) -> bytes:
    """
    Sửa ciphertext để block `block_index` (đếm từ 0, KHÔNG tính IV) khi giải mã
    ra đúng `desired_plaintext_block`, với điều kiện attacker đã biết trước
    nội dung gốc của block đó (known_plaintext_block).

    Lưu ý: block đứng ngay TRƯỚC block_index (hoặc IV nếu block_index == 0)
    sẽ bị hỏng sau khi sửa.
    """
    assert len(known_plaintext_block) == BLOCK_SIZE
    assert len(desired_plaintext_block) == BLOCK_SIZE

    data = bytearray(ciphertext_with_iv)

    # block "điều khiển" nằm trước block mục tiêu 1 block
    # index 0 của block mục tiêu tương ứng với IV (16 byte đầu của data)
    target_prev_start = block_index * BLOCK_SIZE  # vì IV chiếm block đầu tiên trong `data`
    prev_block = bytes(data[target_prev_start: target_prev_start + BLOCK_SIZE])

    delta = xor_bytes(known_plaintext_block, desired_plaintext_block)
    new_prev_block = xor_bytes(prev_block, delta)

    data[target_prev_start: target_prev_start + BLOCK_SIZE] = new_prev_block
    return bytes(data)


def demo():
    server = Server()

    # Giả sử đây là dữ liệu giao dịch có cấu trúc cố định mà attacker biết trước,
    # ví dụ hệ thống chuyển khoản lưu: "amount=3000000;;" (mỗi block 16 byte)
    # Chuỗi phải canh đúng 16 byte/block để minh họa rõ ràng.
    original = b"amount=3000000;;" + b"to=acc00099999;;"
    print("[*] Plaintext goc :", original)

    token = server.encrypt(original)
    print("[*] Ciphertext (IV||CT), hex:", token.hex())

    # Attacker biết block thứ 0 của plaintext là "amount=3000000;;"
    # và muốn nó thành "amount=30000000;" (30 trieu, van du 16 byte)
    known = b"amount=3000000;;"
    desired = b"amount=30000000;"

    forged = bit_flip_attack(token, block_index=0,
                              known_plaintext_block=known,
                              desired_plaintext_block=desired)

    # Giải mã raw để quan sát: block mục tiêu đúng như mong muốn,
    # nhưng IV/block trước đó (ở đây là IV) bị hỏng -> không ảnh hưởng vì IV
    # không mang thông tin nghiệp vụ. Nếu tấn công vào block giữa, block liền
    # trước trong PLAINTEXT sẽ biến thành rác.
    decrypted_raw = server.decrypt_raw(forged)
    print("\n[+] Sau khi bit-flip:")
    print("    Plaintext moi (raw, chua unpad):", decrypted_raw)
    print("    -> block 0 :", decrypted_raw[:16])
    print("    -> block 1 :", decrypted_raw[16:32], "(khong doi vi khong lien quan)")

    assert decrypted_raw[:16] == desired
    print("\n[OK] Da doi 'amount=3000000' -> 'amount=30000000' ma KHONG can biet key.")

    # Minh hoa: neu tan cong vao block o GIUA (khong phai block dau),
    # block LIEN TRUOC no trong plaintext se bi nat -> co the lam padding
    # sai va gay loi khi unpad (day la co so cho Padding Oracle Attack).
    print("\n[*] Neu server dung decrypt_and_check() (co unpad), thu voi ban")
    print("    ghi bi doi giua chuoi se thay exception do padding sai:")
    try:
        server.decrypt_and_check(forged)
        print("    (Khong loi padding trong vi du nay vi ta chi sua block dau/IV)")
    except ValueError as e:
        print("    -> Padding error:", e)


if __name__ == "__main__":
    demo()