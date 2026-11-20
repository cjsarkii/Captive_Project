import asyncio
import os
import requests
import joblib
import time
import concurrent.futures

AI_SOCKET_PATH = "/tmp/test/ai_eval_socket"

# API 엔드포인트 세팅
API_GET_THRESHOLDS = "http://192.168.3.23:8080/api/get_ai_thresholds"
API_ADD_DB_LIST = "http://192.168.3.23:8080/api/add_ai_domain"  # 신규 추가됨!

# 글로벌 임계치 딕셔너리 (초기 기본값)
THRESHOLDS = {"block": 85.0, "doubt_block": 50.0, "doubt_pass": 15.0}

MODEL_PATH = "ai_model.pkl"
print(f"[*] AI 뇌('{MODEL_PATH}')를 불러오는 중...")
try:
    ai_model = joblib.load(MODEL_PATH)
    print("[+] 성공적으로 AI 모델을 장착했습니다!")
except FileNotFoundError:
    print(f"[-] 오류: 모델이 없습니다.")
    exit(1)

recent_evaluations = {}
total_ai_processed_count = 0

# 데이터 전송 버퍼 3대장
db_insert_buffer = []  # DB 동적 리스트(White/Black) 기록용 (신규!)

def fetch_initial_thresholds():
    """test.py가 켜질 때까지 무한 대기하며 최초 임계치 동기화"""
    print("[1/2] 웹 서버(test.py)에서 초기 임계치 동기화 대기 중...")
    while True:
        try:
            res = requests.get(API_GET_THRESHOLDS, timeout=2)
            if res.status_code == 200:
                data = res.json()
                THRESHOLDS["block"] = data.get("block", 85.0)
                THRESHOLDS["doubt_block"] = data.get("doubt_block", 50.0)
                THRESHOLDS["doubt_pass"] = data.get("doubt_pass", 15.0)
                print(f"[+] 초기 임계치 장착 완료: {THRESHOLDS}")
                break
        except Exception:
            print(" -> 웹 서버 오프라인. 3초 후 재시도...")
            time.sleep(3)

async def api_flush_task():
    while True:
        await asyncio.sleep(0.05)
        
        if db_insert_buffer:
            db_payload = db_insert_buffer[:]
            db_insert_buffer.clear()

            def send_chunks_concurrently(dbs):
                # 💡 재섭님 아이디어: 한 번에 네트워크를 통과할 수 있는 안전한 크기(15개)로 쪼갬!
                chunk_size = 15 
                chunks = [dbs[i:i + chunk_size] for i in range(0, len(dbs), chunk_size)]
                
                def send_single_chunk(chunk):
                  for attempt in range(3): # 최대 3회 재시도
                      try:
                          res = requests.post(API_ADD_DB_LIST, json={"domains": chunk}, timeout=2)
                          if res.status_code == 200:
                              break # 성공 시 루프 탈출
                      except Exception as e:
                          if attempt == 2:
                              print(f"[!] test.py 전송 최종 실패 (유실 발생): {e}")
                          time.sleep(0.1) # 0.1초 대기 후 재시도
                        
                # 💡 스레드 10개를 동원해서 쪼개진 박스들을 동시에 병렬로 발송!
                with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
                    executor.map(send_single_chunk, chunks)

            await asyncio.to_thread(send_chunks_concurrently, db_payload)

async def evaluate_and_route(domain, client_ip):
    global total_ai_processed_count
    try:
        probabilities = ai_model.predict_proba([domain])[0]
        ai_score = round(probabilities[1] * 100, 2)
        
        if ai_score >= THRESHOLDS["block"]: 
            status, sync_type, flag, src_type = 3, "black", "차단", "AI"
        elif ai_score >= THRESHOLDS["doubt_block"]:
            status, sync_type, flag, src_type = 4, "white", "정상", "DOUBT"
        elif ai_score >= THRESHOLDS["doubt_pass"]:
            status, sync_type, flag, src_type = 5, "white", "정상", "DOUBT"
        else:
            status, sync_type, flag, src_type = 6, "white", "정상", "AI"
            
        # 💡 오직 DB 버퍼에만 추가합니다.
        db_insert_buffer.append({
            "domain": domain, "status_code": status,
            "source": src_type, "ai_score": ai_score
        })

        total_ai_processed_count += 1
        print(f" -> [AI 완료] Domain: {domain} | Score: {ai_score} | Source: {src_type}")
        print(f"🤖 [AI 툴] 현재까지 분석 처리된 총 URL: {total_ai_processed_count}개")
        
    except Exception as e:
        print(f"[!] AI 추론 에러: {e}")

async def handle_c_engine_request(reader, writer):
    try:
        while True:
            data = await reader.readline()
            if not data:
                break
            
            line = data.decode('utf-8').strip()
            parts = line.split()
            
            # [기존] 도메인 평가 요청 처리 ("naver.com 192.168.2.30")
            if len(parts) == 2:
                domain, client_ip = parts[0], parts[1]
                current_time = time.time()
                if current_time - recent_evaluations.get(domain, 0) < 5:
                    continue
                recent_evaluations[domain] = current_time
                asyncio.create_task(evaluate_and_route(domain, client_ip))
            
            # [신규] 관리자 임계치 갱신 요청 처리 ("CONFIG 85.0 50.0 15.0")
            elif len(parts) == 4 and parts[0] == "CONFIG":
                _, b, db, dp = parts
                THRESHOLDS["block"] = float(b)
                THRESHOLDS["doubt_block"] = float(db)
                THRESHOLDS["doubt_pass"] = float(dp)
                print(f"\n[!] 임계치 갱신 감지! 새 기준 적용: {THRESHOLDS}")
                
    except asyncio.IncompleteReadError:
        pass
    finally:
        writer.close()
        await writer.wait_closed()

async def main():
    fetch_initial_thresholds()

    if os.path.exists(AI_SOCKET_PATH):
        os.remove(AI_SOCKET_PATH)
    server = await asyncio.start_unix_server(handle_c_engine_request, path=AI_SOCKET_PATH)
    
    print(f"[2/2] AI 수신 데몬 가동 완료 ({AI_SOCKET_PATH})")
    
    asyncio.create_task(api_flush_task())
    async with server:
        await server.serve_forever()

if __name__ == "__main__":
    asyncio.run(main())