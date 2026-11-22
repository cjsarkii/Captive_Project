import csv
import time
import requests
import random
import os
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import concurrent.futures

# =========================================================================
# 1. 테스트 모드 및 발사 조건 설정
# =========================================================================
# 💡 [핵심 옵션] 
# "GENERATE" : 9.5만 개 풀에서 새로 뽑고 CSV로 저장한 뒤 테스트 (1차 테스트용)
# "REUSE"    : 이전에 저장해둔 CSV를 불러와서 똑같이 테스트 (2차 검증용)
# "DB_LIVE"  : DB 접속 로그에서 추출한 100% 생존 도메인 전체를 대상으로 테스트
TEST_MODE = "GENERATE" 

SAMPLE_SAVE_FILE = "target_sample_domains.csv" 
DB_LIVE_FILE = "ouput_site_from_db.csv"   # 💡 재섭님이 DB에서 내려받은 파일명
PythonFinalizationError
TARGET_REQUEST_COUNT = 3000  # GENERATE 모드에서만 적용되는 개수
CONCURRENCY = 50             # 스레드 개수

CSV_FILES = [
    "blacklist_ver4_40k.csv", 
    "whitelist_ver4_40k.csv", 
    "blacklist_test_live_verified.csv", 
    "whitelist_test_live_verified.csv"
]

# =========================================================================
# 2. 표본 추출 및 로드 로직
# =========================================================================
def load_and_merge_domains(file_list):
    domain_set = set()
    for file_path in file_list:
        if not os.path.exists(file_path):
            continue
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                reader = csv.reader(f)
                next(reader, None) 
                for row in reader:
                    if row and row[0].strip():
                        domain = row[0].strip()
                        if not domain.startswith("http://"):
                            domain = f"http://{domain}"
                        domain_set.add(domain)
        except Exception as e:
            print(f"[오류] '{file_path}' 로드 실패: {e}")
    return list(domain_set)

target_urls = []

if TEST_MODE == "GENERATE":
    print("=== [1차 테스트] 새로운 표본 추출 및 저장을 시작합니다 ===")
    full_domain_pool = load_and_merge_domains(CSV_FILES)
    POOL_SIZE = len(full_domain_pool)
    
    if POOL_SIZE == 0:
        print("[실패] 병합된 도메인이 없습니다.")
        exit(1)
        
    print(f" -> 원본 병합 및 중복 제거 완료: 총 {POOL_SIZE:,}개의 도메인 풀 확보")
    
    target_urls = random.sample(full_domain_pool, min(TARGET_REQUEST_COUNT, POOL_SIZE))
    
    with open(SAMPLE_SAVE_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["domain"])
        for url in target_urls:
            writer.writerow([url])
            
    print(f" -> [성공] {len(target_urls):,}개의 타겟을 '{SAMPLE_SAVE_FILE}'에 저장했습니다!\n")

elif TEST_MODE == "REUSE":
    print(f"=== [2차 검증] '{SAMPLE_SAVE_FILE}' 파일에서 표본을 불러옵니다 ===")
    if not os.path.exists(SAMPLE_SAVE_FILE):
        print(f"[실패] 저장된 표본 파일이 없습니다. TEST_MODE='GENERATE'로 먼저 실행하세요.")
        exit(1)
        
    with open(SAMPLE_SAVE_FILE, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader, None)
        for row in reader:
            if row and row[0].strip():
                target_urls.append(row[0].strip())
                
    print(f" -> [성공] 기존에 저장된 {len(target_urls):,}개의 타겟 로드 완료!\n")

# 💡 [핵심 변경] DB 추출 라이브 도메인 모드 (전수 검사)
elif TEST_MODE == "DB_LIVE":
    print(f"=== [정밀 폭격] DB 검증 타겟 파일('{DB_LIVE_FILE}')을 전수 조사합니다 ===")
    if not os.path.exists(DB_LIVE_FILE):
        print(f"[실패] '{DB_LIVE_FILE}' 파일이 없습니다. 경로와 파일명을 확인하세요.")
        exit(1)
        
    # DB에서 DISTINCT로 중복을 제거했으므로 바로 리스트에 담아줍니다.
    with open(DB_LIVE_FILE, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        next(reader, None)
        for row in reader:
            if row and row[0].strip():
                domain = row[0].strip()
                # 통신을 위해 http:// 접두사 강제 부착
                if not domain.startswith("http://"):
                    domain = f"http://{domain}"
                target_urls.append(domain)
                
    print(f" -> DB 추출 타겟 총 {len(target_urls):,}개 로드 완료!")
    print(f" -> 💡 설정된 제한 개수(TARGET_REQUEST_COUNT)와 무관하게 파일 내의 '모든 도메인'을 쏩니다!\n")

else:
    print("[오류] TEST_MODE는 'GENERATE', 'REUSE', 'DB_LIVE' 중 하나여야 합니다.")
    exit(1)

TOTAL_REQUESTS = len(target_urls)

# =========================================================================
# 3. HTTP 전용 세션 세팅 및 패킷 발사
# =========================================================================
session = requests.Session()
no_retry = Retry(total=0, connect=0, read=0, redirect=0, status=0)
adapter = HTTPAdapter(max_retries=no_retry, pool_connections=CONCURRENCY, pool_maxsize=CONCURRENCY)

session.mount("http://", adapter) 
session.mount("https://", adapter)

stats = {
    "BLOCKED_PAGE": 0, "ANALYZING": 0, "DOUBT_PAGE": 0,   
    "PASS": 0, "RST_BLOCKED": 0, "DEAD_SITE": 0     
}

def send_single_packet(url):
    try:
        headers = {
            'Connection': 'close',
            'Accept': 'text/html,application/xhtml+xml,application/xml'
        }
        res = session.get(url, headers=headers, timeout=2.5, allow_redirects=False)
        
        if res.status_code == 302:
            loc = res.headers.get('Location', '')
            if 'blocked' in loc: return "BLOCKED_PAGE"
            elif 'analyzing' in loc: return "ANALYZING"
            elif 'doubt' in loc: return "DOUBT_PAGE"
            else: return "PASS"
        else:
            return "PASS"
            
    except requests.exceptions.ConnectionError: return "RST_BLOCKED"
    except requests.exceptions.Timeout: return "RST_BLOCKED"
    except requests.exceptions.RequestException: return "DEAD_SITE"

# =========================================================================
# 4. 멀티스레드 병렬 폭격 로직
# =========================================================================
if __name__ == "__main__":
    print(f"🔥 정밀 스트레스 테스트 시작 (목표: {TOTAL_REQUESTS:,}발) 🔥")
    
    start_time = time.time()
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=CONCURRENCY) as executor:
        results = list(executor.map(send_single_packet, target_urls))
        
    end_time = time.time()
    
    for status in results:
        stats[status] += 1

    print("\n================ 📊 정밀 스트레스 리포트 📊 ================")
    print(f"총 발송 시도 : {TOTAL_REQUESTS:,}건 (소요 시간: {end_time - start_time:.2f}초)")
    print(f"초당 처리량(RPS) : {TOTAL_REQUESTS / (end_time - start_time):.1f} req/sec\n")

    print("[1. 실제 방화벽 라우팅 결과]")
    print(f"  - C엔진 즉각 차단 (/blocked) : {stats['BLOCKED_PAGE']:,}건")
    print(f"  - AI 분석 대기소 납치 (/analyzing) : {stats['ANALYZING']:,}건")
    print(f"  - C엔진 의심 납치 (/doubt) : {stats['DOUBT_PAGE']:,}건")
    print(f"  - 방화벽 정상 통과 (Pass) : {stats['PASS']:,}건")
    print(f"  - C엔진 패킷 강제 드랍 (RST) : {stats['RST_BLOCKED']:,}건 (✅방어 성공)")
    
    print("\n[2. 통계 오차 원인 (방화벽 미도달)]")
    print(f"  - 도메인 사망/연결 실패 (Dead Site) : {stats['DEAD_SITE']:,}건")
    print("============================================================")
    
    valid_traffic = TOTAL_REQUESTS - stats['DEAD_SITE']
    print(f"\n💡 C 엔진 실제 분석/처리 트래픽(Dead Site 제외): {valid_traffic:,}건")