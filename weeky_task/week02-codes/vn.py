import random
import re
import string
from collections import Counter

# 1. Tập từ vựng tiếng Việt không dấu phổ biến nhất để chấm điểm độ chuẩn xác
VIETNAMESE_WORDS = {
    'va', 'cac', 'co', 'cua', 'cho', 'chua', 'con', 'da', 'dang', 'de', 'den',
    'duoc', 'do', 'doi', 'dong', 'gio', 'giua', 'hai', 'hay', 'hien', 'ho',
    'hoat', 'khi', 'khong', 'khac', 'khau', 'la', 'lai', 'lam', 'len', 'loai',
    'mot', 'nam', 'nay', 'ngay', 'nguoi', 'nhan', 'nhieu', 'nhung', 'nhu',
    'noi', 'nuoc', 'o', 'ong', 'phai', 'phap', 'phat', 'phut', 'qua', 'quoc',
    'ra', 'roi', 'sang', 'sau', 'se', 'sinh', 'tai', 'tao', 'thang', 'theo',
    'thi', 'thoi', 'thong', 'thu', 'thuc', 'tien', 'toan', 'toi', 'trong',
    'truoc', 'tu', 'tuyen', 've', 'vi', 'viec', 'vao', 'voi', 'vua', 'bang',
    'dau', 'tran', 'truyen', 'cau', 'phong', 'tap', 'club', 'uefa', 'fpt',
    'ben', 'canh', 'do', 'DTQG'
}

# Các cụm 2, 3 ký tự (N-grams) xuất hiện nhiều nhất trong tiếng Việt không dấu
COMMON_PATTERNS = {
    'NH': 80, 'CH': 75, 'NG': 90, 'TH': 70, 'TR': 65, 'KH': 60, 'PH': 55,
    'AN': 50, 'ON': 45, 'EN': 45, 'IN': 40, 'IE': 50, 'UA': 40, 'UY': 45,
    'ANG': 95, 'ONG': 90, 'ENG': 85, 'INH': 85, 'ANH': 85, 'ONH': 80,
    'THE': 70, 'CON': 65, 'CHO': 65, 'HOA': 60, 'TRA': 60, 'NGU': 65
}

def score_text(text):
    """Chấm điểm bản rõ dựa trên độ khớp từ vựng và N-gram tiếng Việt không dấu."""
    score = 0
    words = re.findall(r'[a-zA-Z]+', text.lower())
    
    # Cộng điểm lớn cho các từ có nghĩa trong tiếng Việt
    for w in words:
        if w in VIETNAMESE_WORDS:
            score += len(w) * 25
            
    # Cộng điểm cho các cặp và bộ ba ký tự chuẩn
    clean_alpha = ''.join(filter(str.isalpha, text.upper()))
    for n in (2, 3):
        for i in range(len(clean_alpha) - n + 1):
            gram = clean_alpha[i:i+n]
            if gram in COMMON_PATTERNS:
                score += COMMON_PATTERNS[gram]
                
    return score

def decrypt(text, key_mapping):
    """Giải mã văn bản theo bảng ánh xạ (giữ nguyên hoa/thường và dấu câu)."""
    res = []
    for ch in text:
        if ch.isalpha():
            is_upper = ch.isupper()
            mapped = key_mapping.get(ch.upper(), ch.upper())
            res.append(mapped if is_upper else mapped.lower())
        else:
            res.append(ch)
    return ''.join(res)

def print_key_mapping_table(mapping):
    """In bảng ánh xạ theo định dạng chuẩn."""
    plain_letters = list(string.ascii_uppercase)
    row1 = " ".join(f"{l:2}" for l in plain_letters)
    row2 = " " + "--" + "+--" * (len(plain_letters) - 1) + " "
    row3 = " ".join(f"{mapping.get(l, l):2}" for l in plain_letters)
    print(row1)
    print(row2)
    print(row3)

def solve_substitution_cipher(ciphertext, restarts=25, max_iter=3000):
    """Dùng Hill Climbing để tự động giải mã đơn bảng thay thế."""
    alphabet = list(string.ascii_uppercase)
    global_best_score = float('-inf')
    global_best_key = {}

    for run in range(restarts):
        # Khởi tạo một hoán vị ngẫu nhiên của 26 chữ cái
        shuffled = alphabet[:]
        random.shuffle(shuffled)
        current_key = dict(zip(alphabet, shuffled))
        
        current_score = score_text(decrypt(ciphertext, current_key))
        no_improvement = 0
        
        while no_improvement < max_iter:
            k1, k2 = random.sample(alphabet, 2)
            neighbor_key = current_key.copy()
            neighbor_key[k1], neighbor_key[k2] = neighbor_key[k2], neighbor_key[k1]
            
            neighbor_score = score_text(decrypt(ciphertext, neighbor_key))
            if neighbor_score > current_score:
                current_score = neighbor_score
                current_key = neighbor_key
                no_improvement = 0
            else:
                no_improvement += 1
                
        if current_score > global_best_score:
            global_best_score = current_score
            global_best_key = current_key

    return global_best_key

# --- Đoạn mã mã hóa đầu vào ---
cipher_text = (
    "Yic blcw uf, wlc cxlbw blk twk ckfb cxflo twlj uk Twlo Pilxki 1 bkcx ukfb eij pl "
    "cxkqic cwlc ulc uic blk twk Twlo Plc ot bf bf wfo two ulk, ulc uic xolj bwlt pkfcx. "
    "Xolo ZUAX Twlo Plc akq uocw jfo ufo ukfb ulcx nq 7 blk twk ckfb cxflo zl nwfcx "
    "xofo wlc blk twk Ufcx Clj L. Tfo ul 5 blk twk ckfb cxflo zl 2 Ufcx Clj L ukfb two "
    "ulk bkcx pkb tric glc. F yfcx ul ck, Twlo Plc twkl Mwopommocig glk pflt pklc pkk "
    "f ylc nit, rfo twlcx Ocufcigol ui xolcw WB ufcx. Jlulj Mlcx twkl cwlc bwlj trlc "
    "Mwopommocig xof rlt nwf nwlc, zo 18 trfcx 23 blk twk ufo mwkfcx jlcx ufcx jlk plo. "
    "Tkq cwoic, yl bkcx twkl cwlc yfcx ul ck Twlo Plc ulcx bwkqic ufo bwlj bwlm. "
    "Tfo mwlo twkl cwlc rlcx trfcx 8 clj akl, ni tk nwo tfo nwfcx bfc trkb toim aklc "
    "pq ufo tkqic ck, bwkcx tl zlc ulcx ukcx cwoik blk twk bk, yl Mlcx bwf yoit. "
    "Blb blk twk jlcx ufcx jlk plo, wflb two ulk f ckfb cxflo bwkl bf cwoik twfo "
    "xolc tlm pkqic zl bwkl wfl cwlm ukfb."
)

best_key = solve_substitution_cipher(cipher_text)

print("\n--- Displays the key mapping in the requested table format: ---")
print_key_mapping_table(best_key)

print("\n--- Decrypted Text (Vietnamese without accents) ---")
print(decrypt(cipher_text, best_key))