import pandas as pd
import random

RAW_BLACKLIST_FILE = "raw_blacklist.txt"
RAW_WHITELIST_FILE = "top-1m.csv"

def clean_domain(domain):
    d = domain.strip().lower()
    if d.startswith("www."):
        d = d[4:]
    return d

def process_blacklist():
    print("[*] 블랙리스트 원본 파싱 중...")
    domains = set()
    try:
        with open(RAW_BLACKLIST_FILE, 'r', encoding='utf-8') as f:
            for line in f:
                if line.startswith("#") or not line.strip():
                    continue
                parts = line.split()
                if len(parts) >= 2 and parts[0] in ["0.0.0.0", "127.0.0.1"]:
                    domain = clean_domain(parts[1])
                    if "localhost" not in domain:
                        domains.add(domain)
    except FileNotFoundError:
        print(f"[!] {RAW_BLACKLIST_FILE} 파일이 없습니다.")
    return list(domains)

def process_whitelist():
    print("[*] 화이트리스트 원본 파싱 중...")
    domains = set()
    try:
        with open(RAW_WHITELIST_FILE, 'r', encoding='utf-8') as f:
            for line in f:
                parts = line.strip().split(',')
                if len(parts) >= 2:
                    domain = clean_domain(parts[1])
                    domains.add(domain)
    except FileNotFoundError:
        print(f"[!] {RAW_WHITELIST_FILE} 파일이 없습니다.")
    return list(domains)

def main():
    print("="*50)
    print(" 📦 AI 학습용(누적) 및 테스트용 데이터 분리 추출기")
    print("="*50)

    black_pool = process_blacklist()
    white_pool = process_whitelist()
    
    print(f"\n -> 파싱 완료! 신규 블랙리스트: {len(black_pool)}개 / 화이트리스트: {len(white_pool)}개")
    
    if len(black_pool) < 50000 or len(white_pool) < 50000:
        print("[!] 경고: 원본 데이터가 5만 개 미만입니다. 가능한 만큼만 추출합니다.")

    random.shuffle(black_pool)
    random.shuffle(white_pool)

    # 1. AI 학습용 누적 파일 생성 (1만, 2만, 3만, 4만)
    versions = {
        "ver1": 10000,
        "ver2": 20000,
        "ver3": 30000,
        "ver4": 40000
    }

    print("\n[*] AI 학습용 누적 CSV 생성을 시작합니다...")
    for ver_name, size in versions.items():
        b_chunk = black_pool[:size]
        w_chunk = white_pool[:size]
        
        b_filename = f"blacklist_{ver_name}_{size//1000}k.csv"
        w_filename = f"whitelist_{ver_name}_{size//1000}k.csv"
        
        pd.DataFrame({"fixed_blacklist_domain": b_chunk}).to_csv(b_filename, index=False)
        pd.DataFrame({"fixed_whitelist_domain": w_chunk}).to_csv(w_filename, index=False)
        print(f" [+] {ver_name} 완료: {b_filename}, {w_filename}")

    # 2. C 엔진 패킷 테스트용 타겟 파일 생성 (40,000 ~ 50,000 인덱스 활용)
    print("\n[*] 미지 URL 접속 테스트용 타겟 CSV 생성을 시작합니다...")
    test_b_chunk = black_pool[40000:50000] if len(black_pool) >= 50000 else black_pool[40000:]
    test_w_chunk = white_pool[40000:50000] if len(white_pool) >= 50000 else white_pool[40000:]
    
    pd.DataFrame({"fixed_blacklist_domain": test_b_chunk}).to_csv("blacklist_test_target.csv", index=False)
    pd.DataFrame({"fixed_whitelist_domain": test_w_chunk}).to_csv("whitelist_test_target.csv", index=False)
    print(f" [+] 테스트 타겟 완료: blacklist_test_target.csv ({len(test_b_chunk)}개), whitelist_test_target.csv ({len(test_w_chunk)}개)")

    print("\n[완료] 표본 생성이 끝났습니다.")

if __name__ == "__main__":
    main()