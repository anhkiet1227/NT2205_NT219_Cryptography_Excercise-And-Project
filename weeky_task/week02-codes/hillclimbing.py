import random
import string
from collections import Counter

# Tập từ điển tiếng Anh cơ bản để thuật toán nhận diện cấu trúc từ hợp lệ
COMMON_WORDS = set([
    'THE', 'BE', 'TO', 'OF', 'AND', 'A', 'IN', 'THAT', 'HAVE', 'I', 'IT', 'FOR',
    'NOT', 'ON', 'WITH', 'HE', 'AS', 'YOU', 'DO', 'AT', 'THIS', 'BUT', 'HIS', 'BY',
    'FROM', 'THEY', 'WE', 'SAY', 'HER', 'SHE', 'OR', 'AN', 'WILL', 'MY', 'ONE',
    'ALL', 'WOULD', 'THERE', 'THEIR', 'WHAT', 'SO', 'UP', 'OUT', 'IF', 'ABOUT',
    'WHO', 'GET', 'WHICH', 'GO', 'ME', 'WHEN', 'MAKE', 'CAN', 'LIKE', 'TIME',
    'NO', 'JUST', 'HIM', 'KNOW', 'TAKE', 'PEOPLE', 'INTO', 'YEAR', 'YOUR', 'GOOD',
    'SOME', 'COULD', 'THEM', 'SEE', 'OTHER', 'THAN', 'THEN', 'NOW', 'LOOK', 'ONLY',
    'COME', 'ITS', 'OVER', 'THINK', 'ALSO', 'BACK', 'AFTER', 'USE', 'TWO', 'HOW',
    'OUR', 'WORK', 'FIRST', 'WELL', 'WAY', 'EVEN', 'NEW', 'WANT', 'BECAUSE', 'ANY',
    'THESE', 'GIVE', 'DAY', 'MOST', 'US', 'WIFE', 'CHILDREN', 'FRIENDS', 'HOUSE',
    'ROOM', 'TABLE', 'MEALS', 'NIGHT', 'HOURS', 'BED', 'SERVE', 'EITHER', 'NEITHER',
    'RELATIVES', 'UNUSUAL', 'ALONE', 'SINGLE', 'CLUB', 'MEMBERS', 'GUEST', 'EXACTLY'
])

# Trigram / Quadgram có xác suất cao trong tiếng Anh
PATTERNS = {
    'THE': 80, 'AND': 70, 'ING': 70, 'ENT': 60, 'ION': 60, 'FOR': 50,
    'NDE': 50, 'HAS': 50, 'NCE': 50, 'TIS': 45, 'OFT': 45, 'MEN': 45,
    'VER': 45, 'HIS': 50, 'RES': 40, 'ILL': 40, 'NOT': 50, 'WAS': 50,
    'WHI': 55, 'HIC': 55, 'ICH': 55, 'WIT': 50, 'ITH': 50, 'THAT': 90,
    'WITH': 85, 'HAVE': 80, 'WHICH': 100, 'THERE': 85, 'THEIR': 85
}

ENGLISH_FREQ_ORDER = 'ETAOINSHRDLCUMWFGYPBVKJXQZ'

def score_text(text):
    """Đánh giá chất lượng bản rõ dựa trên từ hợp lệ và N-gram."""
    score = 0
    words = [w.strip(string.punctuation).upper() for w in text.split()]
    
    # Điểm thưởng lớn nếu từ giải mã có trong từ điển
    for w in words:
        if len(w) > 0 and w in COMMON_WORDS:
            score += len(w) * 20  # Từ càng dài điểm càng cao

    # Điểm thưởng cho các cụm ký tự phổ biến
    clean_alpha = ''.join(filter(str.isalpha, text.upper()))
    for length in [3, 4, 5]:
        for i in range(len(clean_alpha) - length + 1):
            gram = clean_alpha[i:i+length]
            if gram in PATTERNS:
                score += PATTERNS[gram]

    return score

def decrypt(text, key_mapping):
    result = []
    for char in text:
        if char.isalpha():
            is_upper = char.isupper()
            dec_char = key_mapping.get(char.upper(), char.upper())
            result.append(dec_char if is_upper else dec_char.lower())
        else:
            result.append(char)
    return ''.join(result)

def get_frequency_seed(ciphertext):
    counts = Counter(''.join(filter(str.isalpha, ciphertext.upper())))
    sorted_cipher = [item[0] for item in counts.most_common()]
    
    mapping = {}
    for i, c in enumerate(sorted_cipher):
        mapping[c] = ENGLISH_FREQ_ORDER[i]
        
    remaining_plain = [c for c in string.ascii_uppercase if c not in mapping.values()]
    for c in string.ascii_uppercase:
        if c not in mapping:
            mapping[c] = remaining_plain.pop(0)
            
    return mapping

def print_key_mapping_table(mapping):
    plain_letters = list(string.ascii_uppercase)
    row1 = " ".join(f"{letter:2}" for letter in plain_letters)
    row2 = " " + "--" + "+--"*(len(plain_letters)-1) + " "
    row3 = " ".join(f"{mapping[letter]:2}" for letter in plain_letters)
    print(row1)
    print(row2)
    print(row3)

def solve_cipher(ciphertext, max_iterations=4000, restarts=15):
    alphabet = list(string.ascii_uppercase)
    global_best_key = {}
    global_best_score = float('-inf')

    initial_seed = get_frequency_seed(ciphertext)

    for run in range(restarts):
        if run == 0:
            current_key = initial_seed.copy()
        else:
            current_key = initial_seed.copy()
            for _ in range(random.randint(1, 4)):
                k1, k2 = random.sample(alphabet, 2)
                current_key[k1], current_key[k2] = current_key[k2], current_key[k1]

        current_score = score_text(decrypt(ciphertext, current_key))
        
        iteration = 0
        while iteration < max_iterations:
            k1, k2 = random.sample(alphabet, 2)
            neighbor_key = current_key.copy()
            neighbor_key[k1], neighbor_key[k2] = neighbor_key[k2], neighbor_key[k1]
            
            neighbor_score = score_text(decrypt(ciphertext, neighbor_key))
            
            if neighbor_score > current_score:
                current_score = neighbor_score
                current_key = neighbor_key
                iteration = 0
            else:
                iteration += 1

        if current_score > global_best_score:
            global_best_score = current_score
            global_best_key = current_key

    return global_best_key

# --- Chạy giải mã ---
cipher_text = (
    "hzsrnqc klyy wqc flo mflwf ol zqdn nsoznj wskn lj xzsrbjnf, "
    "wzsxz gqv zqhhnf ol ozn glco zlfnco hnlhrn; nsoznj jnrqosdnc lj fnqj kjsnfbc, "
    "wzsxz sc xnjoqsfrv gljn efeceqr. zn rsdnb qrlfn sf zsc zlecn sf cqdsrrn jlw, "
    "wzsoznj flfn hnfnojqonb. q csfyrn blgncosx cekksxnb ol cnjdn zsg. "
    "zn pjnqmkqconb qfb bsfnb qo ozn xrep, qo zlejc gqozngqosxqrrv ksanb, "
    "sf ozn cqgn jllg, qo ozn cqgn oqprn, fndnj oqmsfy zsc gnqrc wsoz loznj gngpnjc, "
    "gexz rncc pjsfysfy q yenco wsoz zsg; qfb wnfo zlgn qo naqxorv gsbfsyzo, "
    "lfrv ol jnosjn qo lfxn ol pnb. zn fndnj ecnb ozn xlcv xzqgpnjc wzsxz ozn "
    "jnkljg hjldsbnc klj soc kqdlejnb gngpnjc. zn hqccnb onf zlejc leo lk ozn "
    "ownfov-klej sf cqdsrrn jlw, nsoznj sf crnnhsfy lj gqmsfy zsc olsrno."
)

print("Đang chạy thuật toán tối ưu hóa tự động...")
best_mapping = solve_cipher(cipher_text)

print("\n--- Bảng ánh xạ tìm được ---")
print_key_mapping_table(best_mapping)

print("\nDecrypted Text:")
print(decrypt(cipher_text, best_mapping))