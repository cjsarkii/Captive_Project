import os
import sys
import socket
import time

SYNC_WAIT_SOCKET = "/tmp/test/sync_wait_socket"

print("=== [게이트키퍼] PCAP 백엔드 연결 시도 중... ===")

client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)

# 1. PCAP 백엔드가 켜질 때까지 전화 걸기 (이 부분은 상대가 전화를 안 받으면 
# 끊어지기 때문에 재발신을 위한 최소한의 텀(sleep)이 필요합니다. 단, 조용히 둡니다.)
while True:
    try:
        client.connect(SYNC_WAIT_SOCKET)
        # 연결 성공하면 루프 탈출
        break
    except socket.error:
        # 연결 거부 시 1초 뒤 재발신 (로그 안 찍음)
        time.sleep(1)

print("[OK] PCAP 백엔드 연결 성공. 웹 서버 동기화 완료를 조용히 대기합니다 (Blocking)...")

# 2. 수화기 들고 대기하기 (블로킹 모드)
# recv() 함수는 상대방이 데이터를 쏴줄 때까지 다음 줄로 넘어가지 않고 여기서 영원히 멈춰있습니다. (CPU 0%)
data = client.recv(1024) 

if data == b"SYNC_DONE":
    print("=== [게이트키퍼] 동기화 완료 신호 수신! C 엔진 패킷 캡처를 시작합니다. ===")
    
client.close()
# 스크립트 종료 -> C 엔진 system() 탈출 -> pcap_loop 시작