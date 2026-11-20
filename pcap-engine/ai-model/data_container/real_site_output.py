import pandas as pd
import asyncio
import time
import os
from concurrent.futures import ThreadPoolExecutor

FILES_TO_CHECK = [
    {"filename": "blacklist_test_target.csv", "col": "fixed_blacklist_domain"},
    {"filename": "whitelist_test_target.csv", "col": "fixed_whitelist_domain"}
]

async def check_domain(domain, semaphore):
    # 세마포어로 동시 연결 수(500개) 제한
    async with semaphore:
        try:
            # 80번 포트로 TCP SYN 연결 (3-Way Handshake)만 확인
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(domain, 80), 
                timeout=2.5
            )
            # GET 요청 없이 즉시 FIN(연결 종료) 발송
            writer.close()
            await writer.wait_closed()
            return domain, True
        except Exception:
            # Timeout, ConnectionRefused, DNS 실패 등은 모두 False 처리
            return domain, False

async def process_file(file_info):
    filename = file_info["filename"]
    col_name = file_info["col"]
    
    if not os.path.exists(filename):
        print(f"[!] {filename} 파일이 없습니다.")
        return

    print(f"\n[*] {filename} 접속 검증 시작...")
    df = pd.read_csv(filename)
    all_domains = df[col_name].dropna().tolist()
    
    if not all_domains:
        return

    # OS 파일 디스크립터 한계(통상 1024) 방어용 세마포어
    semaphore = asyncio.Semaphore(500)
    valid_domains = []
    
    # 💡 [핵심 개선 1] 1만 개를 통째로 쏟아붓지 않고 1000개 단위(Chunk)로 잘라서 처리
    chunk_size = 1000
    total = len(all_domains)
    
    for i in range(0, total, chunk_size):
        chunk = all_domains[i:i + chunk_size]
        tasks = [check_domain(d, semaphore) for d in chunk]
        
        results = await asyncio.gather(*tasks)
        valid_domains.extend([d for d, is_valid in results if is_valid])
        
        # 답답하지 않게 진행률 출력
        print(f"  -> 진행률: {min(i + chunk_size, total)} / {total} 완료 (현재 누적 생존: {len(valid_domains)}개)")
        
    print(f" [+] 검증 완료: 원본 {total}개 -> 유효 도메인 {len(valid_domains)}개 생존")
    
    out_filename = filename.replace("_target.csv", "_live_verified.csv")
    pd.DataFrame({col_name: valid_domains}).to_csv(out_filename, index=False)
    print(f" [+] 테스트용 파일 생성 완료: {out_filename}")

async def main():
    # 💡 [핵심 개선 2] DNS 질의 병목을 없애기 위해 비동기 이벤트 루프의 
    # 백그라운드 스레드 풀 크기를 200개로 대폭 확장합니다.
    loop = asyncio.get_running_loop()
    loop.set_default_executor(ThreadPoolExecutor(max_workers=200))
    
    start_time = time.time()
    for f in FILES_TO_CHECK:
        await process_file(f)
    print(f"\n[완료] 총 접속 테스트 소요 시간: {time.time() - start_time:.2f}초")

if __name__ == "__main__":
    asyncio.run(main())