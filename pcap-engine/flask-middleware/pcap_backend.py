import socket
import requests  # 서버 간 HTTP 통신을 위한 라이브러리 추가
import threading  # uds 서버역할의 스레드를 백그라운드로 하나돌리기위함
import asyncio
import os
import json
import time
from flask import Flask, request, render_template, jsonify, abort
from waitress import serve
import concurrent.futures

app = Flask(__name__)

SOCKET_PATH = "/tmp/test/authorized_ip"              # WR(Python -> C)
DOMAIN_SOCK_PATH = "/tmp/test/domain_sync.sock"      # WR(Pyhton -> C)

GC_SOCKET_PATH = "/tmp/test/ip_update_socket"        # RC(C -> Python)
TOKEN_SOCKET_PATH = "/tmp/test/token_socket"         # RC(C -> Python)
LOG_SOCK_PATH = "/tmp/test/packet_log_socket"        # RC(C -> Python)
# RC(sync_runner -> Pyhton)
SYNC_WAIT_SOCKET = "/tmp/test/sync_wait_socket"
AI_SOCKET_PATH = "/tmp/test/ai_eval_socket"  # C엔진과 같이 쓴다!


# 웹서버+백엔드 PC(192.168.3.23)의 인증 검증 API 주소
API_SERVER_URL = "http://192.168.3.23:8080/api/verify"
# 웹서버+백엔드 pc의 인증테이블 인증데이터 삭제 api 주소
API_AUTH_IP_DELETE = "http://192.168.3.23:8080/api/logout"
API_INITIAL_SYNC = "http://192.168.3.23:8080/api/active_sessions"       # 초기동기화 api
API_POLICY = "http://192.168.3.23:8080/api/policy"

DJANGO_API_URL_NORMAL = "http://192.168.3.23:8080/api/web_access_log"
DJANGO_API_URL_THREAT = "http://192.168.3.23:8080/api/unauth_threat_log"  # 💡 통합된 위협 로그 API
DJANGO_API_URL_BLOCK = "http://192.168.3.23:8080/api/blacklist_log"
DJANGO_API_URL_MAC_ERR = "http://192.168.3.23:8080/api/mac_mismatch_log"

# Django(Waitress) WSGI 서버가 떠있는 로컬 주소 및 포트
DJANGO_BASE_URL = "http://192.168.3.23:8080"

valid_tokens = set()  # 발급된 토큰들을 임시로 저장하는 공간

# 💡 [전역 변수] 중복 실행 방지용 스레드 자물쇠와 마지막 성공 시간 기록
sync_lock = threading.Lock()
last_sync_time = 0
total_backend_received_count = 0

# 💡 [신규] 단건 갱신 버퍼 및 락 추가
single_update_buffer = []
single_update_lock = threading.Lock()

# 💡 상단 전역 변수 영역에 추가 (DGA 중복 로그 방지용 임시 메모리)
dga_debounce_cache = {}

def consume_token_strict(req_token):
    """
    브라우저의 리다이렉트 속도가 C 엔진의 UDS 전송 속도보다 빠를 때 발생하는 
    경쟁 상태를 극복하기 위해, 최대 1초(0.05초 간격 * 20회)간 토큰 도착을 대기합니다.
    """
    if not req_token:
        return False
    
    # 0.05초씩 최대 20번(1초) 셋(Set)을 확인하며 기다립니다.
    for _ in range(20):
        if req_token in valid_tokens:
            valid_tokens.remove(req_token) # 확인 즉시 파기 (단 1회용 보장)
            return True
        time.sleep(0.05) # 아직 안 왔으면 50ms 대기 후 재확인
        
    # 1초를 꽉 채워 기다렸는데도 UDS로 안 넘어왔다면, 이건 100% 비정상 접근!
    return False

# =========================================================
# [신규 함수] C 엔진으로 도메인을 스트리밍하는 함수 (W: / B: / END 규칙)
# =========================================================


def send_domains_to_uds(domains, sync_type="black"):
  client_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
  try:
    client_socket.connect(DOMAIN_SOCK_PATH)
    prefix = "B" if sync_type == "black" else "W"

    for item in domains:
      domain_name = item.get("domain", "")
      # 장고가 상태 코드를 안 주면 기본값으로 세팅 (블랙은 1, 화이트는 2)
      status_code = item.get("status_code", 1 if sync_type == "black" else 2)
      ai_score = item.get("ai_score", -1.0)

      if domain_name:
        # [수정] 4덩어리 포맷으로 조립: "W:2:-1.0:naver.com\n"
        client_socket.sendall(
            f"{prefix}:{status_code}:{ai_score}:{domain_name}\n".encode("utf-8"))

    client_socket.sendall(b"END\n")
    return True
  except socket.error as e:
    print(f"[도메인 UDS 에러] C 엔진 연결 실패: {e}")
    return False
  finally:
    client_socket.close()


# =========================================================================
# [신규 추가] 초고속 비동기(Asyncio) UDS 수신 엔진
# =========================================================================
log_buffer = []

async def api_flush_task():
  """로그 버퍼에 쌓인 데이터를 백그라운드에서 꺼내서 장고 API로 쏩니다."""
  while True:
    await asyncio.sleep(0.5)  # 0.5초마다 버퍼 확인
    if not log_buffer:
      continue

    # 락 역할: 현재까지 쌓인 것만 잘라서 가져오기
    logs_to_send = log_buffer[:]
    log_buffer.clear()

   # 💡 [핵심] 수백 개의 로그를 하나씩 기다리며 쏘지 않고, 스레드 20개를 동원해 동시에 폭격!
    def send_single_log(item):
        payload, url = item
        try:
            requests.post(url, json=payload, timeout=2)
        except Exception as e:
            pass # 이제 test.py가 튼튼해서 타임아웃 날 일이 거의 없습니다.
        
    def send_requests_concurrently(logs):
            with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
                executor.map(send_single_log, logs)

    await asyncio.to_thread(send_requests_concurrently, logs_to_send)


async def handle_log_client(reader, writer):
  """C 워커 스레드가 쏘는 패킷 로그를 병렬로 수신하여 버퍼에 담음"""
  global dga_debounce_cache
  try:
    while True:
      data = await reader.read(8192)
      if not data:
        break

      messages = data.decode('utf-8').strip().split('\n')
      for msg in messages:
        if not msg:
          continue
        parts = msg.split()

        if "LOG_DNS_ERROR" in msg:
            print(f">>> [Gate 2] pcap_backend 수신: '{msg}' (전달받은 인자개수: {len(parts)}개)")
            
        if len(parts) >= 3:
          log_type = parts[0]
          client_ip = parts[1]

          # 🚨 1. MAC 스푸핑 (순수 위협 테이블로 직행)
          if log_type == "LOG_MAC_ERR":
            payload = {
                "ip_address": client_ip,
                "mac_address": parts[2],
                "threat_type": "MAC_SPOOFING",
                "target_info": "인증 IP와 MAC주소 불일치",
                "action_taken": "BLOCKED"
            }
            log_buffer.append((payload, DJANGO_API_URL_THREAT))

          # 🚨 2. DGA 의심 패킷 (UDP NXDOMAIN) -> 2초 디바운싱 후 인증/미인증 직행 라우팅
          elif log_type in ("LOG_DNS_ERROR", "LOG_UNAUTH_DNS") and len(parts) >= 5:
            target_url = parts[2]

            cache_key = f"{client_ip}_{target_url}"
            current_time = time.time()
            if cache_key in dga_debounce_cache and (current_time - dga_debounce_cache[cache_key]) < 2.0:
                continue

            if len(dga_debounce_cache) > 1000:
                dga_debounce_cache.clear()
            dga_debounce_cache[cache_key] = current_time

            if log_type == "LOG_UNAUTH_DNS":
                # 미인증 PC: MAC 포함하여 위협 테이블 API로 직행
                payload = {
                    "ip_address": client_ip,
                    "mac_address": parts[5] if len(parts) >= 6 else "UNKNOWN",
                    "threat_type": "DGA_NXDOMAIN",
                    "target_info": target_url,
                    "action_taken": "DETECTED",
                }
                log_buffer.append((payload, DJANGO_API_URL_THREAT))
                print(f"미인증 PC >>> DGA도메인 접속 시도 / IP: {payload['ip_address']}, MAC: {payload['mac_address']}, URL: {payload['target_info']}")
            else:
                # 인증 PC: MAC 없이 기존 web_access_log API로 전송
                payload = {
                    "client_ip": client_ip,
                    "target_url": target_url,
                    "access_flag": "DGA의심",
                    "ai_status_code": int(parts[3]),
                    "ai_score": float(parts[4]),
                }
                log_buffer.append((payload, DJANGO_API_URL_NORMAL))

          # ✅ 3. 정상 접속 / 미지 도메인 대기 / 단순 차단 (일반 로그로 분류)
          elif log_type in ["LOG_NORMAL", "LOG_BLOCK", "LOG_UNKNOWN"] and len(parts) >= 5:
            flag = "정상"
            if log_type == "LOG_BLOCK": flag = "차단"
            elif log_type == "LOG_UNKNOWN": flag = "미지"
            
            payload = {
                "client_ip": client_ip,
                "target_url": parts[2],
                "access_flag": flag,
                "ai_status_code": int(parts[3]),
                "ai_score": float(parts[4])
            }
            log_buffer.append((payload, DJANGO_API_URL_NORMAL))

  except asyncio.CancelledError:
    pass
  finally:
    writer.close()

async def handle_token_client(reader, writer):
  """C 워커 스레드가 쏘는 토큰을 병렬로 수신하여 전역 셋(Set)에 담음"""
  try:
    while True:
      data = await reader.read(4096)
      if not data:
        break

      messages = data.decode('utf-8').strip().split('\n')
      for msg in messages:
        if msg:
          valid_tokens.add(msg)
  except asyncio.CancelledError:
    pass
  finally:
    writer.close()


async def uds_async_main():
  if os.path.exists(LOG_SOCK_PATH):
    os.remove(LOG_SOCK_PATH)
  if os.path.exists(TOKEN_SOCKET_PATH):
    os.remove(TOKEN_SOCKET_PATH)

  # 5개의 워커 스레드가 동시에 붙어도 다 받아줌!
  log_server = await asyncio.start_unix_server(handle_log_client, path=LOG_SOCK_PATH)
  token_server = await asyncio.start_unix_server(handle_token_client, path=TOKEN_SOCKET_PATH)

  print("[시스템] 초고속 비동기 UDS 엔진 가동 완료 (로그 & 토큰)")

  asyncio.create_task(api_flush_task())

  async with log_server, token_server:
    await asyncio.gather(log_server.serve_forever(), token_server.serve_forever())

# 💡 [신규 추가] 대형 트럭(Batch) 전용 접수처
@app.route("/api/batch_update", methods=["POST"])
def batch_domain_update():
    data = request.json
    batch_list = data.get("batch", [])
    
    if not batch_list:
        return jsonify({"status": "error", "message": "Batch is missing"}), 400

    # 💡 1초 만에 100개가 와도, 버퍼(리스트)에 통째로 쏟아붓고 0.01초 만에 응답 종료!
    with single_update_lock:
        single_update_buffer.extend(batch_list)
        
    return jsonify({"status": "success", "queued": len(batch_list)}), 200


def run_async_uds_in_background():
  """비동기 수신 엔진을 래퍼 스레드에서 돌리기 위한 함수"""
  loop = asyncio.new_event_loop()
  asyncio.set_event_loop(loop)
  try:
    loop.run_until_complete(uds_async_main())
  except KeyboardInterrupt:
    pass
  finally:
    loop.close()


def gc_uds_server():
  # 여기 웹서버 프로세스 재시작할때 기존에 쓰던 GC_SOCKET_PATH의 파일이 남아있으면 bind()때 이미사용중이라고 에러발생 대비
  if os.path.exists(GC_SOCKET_PATH):
    os.remove(GC_SOCKET_PATH)  # exits()로 진짜있는지 확인후 있다면 remove
    # 파일의 권한,삭제,조회등 os의 커널명령을 직접내리려면 import os가 필요 그래서 쓰는중

  server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
  server.bind(GC_SOCKET_PATH)
  server.listen(5)
  # os.chmod(GC_SOCKET_PATH, 0o666) 클라 , 서버 둘다 root 이기때문에 굳이 필요없음

  print(f"[UDS 서버] C 프로그램(GC) 통보 대기 중... ({GC_SOCKET_PATH})")

  while True:
    conn, _ = server.accept()  # 소켓fd와 , 주소 튜플로반환
    print("수신성공!!!!")
    data = conn.recv(1024).decode('utf-8').strip()

    if data:
      user_online_ip = data  # 인증ip
      print(
          f"[UDS 수신] C 프로그램 -> Host ID {user_online_ip} 차단 통보\n-> 사용자 자리비움으로 인한 인증해제")

      # DB 쿼리 없이, 순수하게 백엔드 서버로 JSON 데이터만 쏴줍니다.
      try:
        # POST 방식
        response = requests.post(
            API_AUTH_IP_DELETE,
            json={"user_online_ip": user_online_ip},
            timeout=3  # 3초 안에 응답 안 오면 끊음 (C 프로그램엔 영향 없음)
        )
        print(f"[API 전달 완료] 백엔드 응답 코드: {response.status_code}")
        res = response.json()
        # 실패시
        if res.get("is_login") == False:
          print(res.get("message"))

      except Exception as e:
        print(f"[API 전달 실패] 백엔드 서버 연결 오류: {e}")

    conn.close()


@app.after_request
def add_header(response):
  response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
  return response


@app.route("/", methods=["GET"])
def index():
  # 바로 출력하지말고 토큰값을 가져와서 출력
  req_token = request.args.get("token")

  # 토큰이 없거나, C프로그램이 보내준 유효 토큰 목록에 없다면 403 차단
  if not consume_token_strict(req_token):
        abort(403)
  return render_template("index.html")


@app.route("/blocked", methods=["GET"])
def blocked_site():
  req_token = request.args.get("token")
  if not consume_token_strict(req_token):
          abort(403)
  return render_template("blocked_page.html")

@app.route("/ban", methods=["GET"])
def ban_site():
  req_token = request.args.get("token")

  if not consume_token_strict(req_token):
          abort(403)
  return render_template("ban_page.html")


@app.route("/analyzing", methods=["GET"])
def show_analyzing_page():
  req_token = request.args.get("token")
  target_url = request.args.get("url", "")

  # 토큰 검증 (기존 ban, blocked 페이지와 동일한 로직)
  if not consume_token_strict(req_token):
          abort(403)

  # ai_analyzing.html 템플릿을 렌더링하면서 돌아갈 URL을 넘겨줌
  return render_template("ai_analyzing.html", return_url=target_url)

# 💡 [신규 추가] C 엔진이 의심(DOUBT) 상태일 때 리다이렉트 시키는 창구
@app.route("/doubt", methods=["GET"])
def doubt_site():
    req_token = request.args.get("token")
    target_url = request.args.get("url", "")
    client_ip = request.args.get("ip", "")
    
    if not consume_token_strict(req_token):
            abort(403)
    
    return render_template("doubt_page.html", target_url=target_url, client_ip=client_ip)

@app.route("/auth", methods=["POST"])
def auth():
  user_name = request.form.get("emp_name")
  user_emp_number = request.form.get("emp_number")
  client_ip = request.remote_addr
  host_id = client_ip.split(".")[-1]

  # [추가 1] C 프로그램의 mac_addr_cache 에서 MAC 주소 얻어오기
  client_mac = send_and_receive_uds(f"GETMAC {host_id}")

  # 만약 C 프로그램이 켜져있지 않거나 값을 못가져왔다면 예외처리
  if not client_mac:
    client_mac = "00:00:00:00:00:00"

  try:
    # [수정] DB서버(Django)에 검증 요청할 때 MAC 주소도 함께 전송
    api_response = requests.post(API_SERVER_URL, json={
        "emp_name": user_name,
        "emp_number": user_emp_number,
        "user_online_ip": host_id,
        "user_online_mac": client_mac  # 팀원의 장고 서버가 받을 수 있게 추가
    }, timeout=3)

    if api_response.status_code == 200:
      result_data = api_response.json()

      if result_data.get("is_valid") == True:
        # 중복 로그인으로 밀려난 기존 PC 처리
        kick_host_id = result_data.get("kick_host_id")
        if kick_host_id:
          send_and_receive_uds(f"DEL {kick_host_id}")

        try:
          # [추가 2] 검증 성공 시, IP와 MAC을 함께 묶어서 C 프로그램에 최종 승인(AUTH) 통보
          send_and_receive_uds(f"AUTH {host_id} {client_mac}")
          return render_template("success.html", user_name=user_name, user_emp_number=user_emp_number)
        except Exception as e:
          return f"❌ 시스템 내부 오류(UDS 통신 실패): {str(e)}", 500

      else:
        # 💡 [여기만 추가됨!] is_valid가 False일 때, 사유(reason)를 확인!
        if result_data.get("reason") == "banned":
          ban_msg = result_data.get("message", "관리자에 의해 네트워크 접근이 제한된 계정입니다.")
          return render_template("user_ban_page.html", message=ban_msg)

        # 밴이 아닌 일반 인증 실패(정보 불일치 등)
        return render_template("fail.html")

    else:
      return render_template("fail.html")

  except Exception as e:
    # 💡 [기존 로직 유지] 장고 서버 통신 실패 등의 외부 에러 방어
    return render_template("fail.html")


def send_and_receive_uds(message):
  client_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
  try:
    client_socket.connect(SOCKET_PATH)
    # C 프로그램으로 명령어 전송
    client_socket.sendall(f"{message}\n".encode("utf-8"))

    # 만약 전송한 명령어가 GETMAC 이라면 C 프로그램의 응답(MAC 주소)을 기다림
    if message.startswith("GETMAC"):
      # Null 바이트와 공백을 깔끔하게 제거하여 수신
      response = client_socket.recv(1024).decode("utf-8").strip('\x00\n\r ')
      return response

    return True  # GETMAC이 아닌 단순 전송(RELOAD, AUTH 등)은 True 반환

  except socket.error as e:
    print(f"[UDS 에러] 통신 실패: {e}")
    return None
  finally:
    client_socket.close()

# =========================================================
# 웹서버 백엔드(192.168.3.23)가 변경된 정책을 실시간으로 쏴주는 곳
# =========================================================


@app.route("/api/update_policy", methods=["POST"])
def update_policy_realtime():
  data = request.json
  safe_start = data.get("safe_zone_start", 9)
  safe_end = data.get("safe_zone_end", 18)
  interval = data.get("expire_interval", 600)

  try:
    # C 프로그램(방화벽 엔진)으로 UDS 정책 갱신 신호 전송
    send_and_receive_uds(f"POLICY {safe_start} {safe_end} {interval}")
    print(
        f"\n[PCAP 로그] 관리자 정책 실시간 갱신 수신: 출근 {safe_start}시, 퇴근 {safe_end}시, 주기 {interval}초")
    return jsonify({"status": "success"}), 200
  except Exception as e:
    print(f"[PCAP 에러] 정책 갱신 UDS 전송 실패: {e}")
    return jsonify({"status": "error", "message": str(e)}), 500

# 웹서버 백엔드(192.168.3.23)가 쏴주는 데이터를 받는 곳


@app.route("/api/update_domains", methods=["POST"])
def update_domains():
  data = request.json
  sync_type = data.get("sync_type", "black")
  domains = data.get("domains", [])

  if send_domains_to_uds(domains, sync_type):
    print(
        f"\n[PCAP 로그] 총 {len(domains)}개의 {sync_type.upper()} 도메인(최초 동기화)을 방화벽 엔진으로 갱신했습니다.")
    return jsonify({"status": "success", "count": len(domains)}), 200
  else:
    return jsonify({"status": "error", "message": "C 엔진 UDS 전송 실패"}), 500

@app.route("/api/django_boot", methods=["POST"])
def django_boot_hook():
    """test.py가 켜질 때 자동으로 여기를 찌릅니다."""
    print("\n[시스템 알림] Django 서버(test.py)의 부팅/재부팅을 감지했습니다!")
    
    # 💡 네 아이디어 완벽 적용! C 엔진이 살아있을 때만 동기화를 쏩니다.
    if is_c_server_alive(DOMAIN_SOCK_PATH):
        print(" -> C 엔진이 실행 중이므로, 즉시 최신 DB 상태 동기화를 시작합니다.")
        threading.Thread(target=push_latest_db_state_to_c_engine, daemon=True).start()
    else:
        print(" -> [보류] C 엔진이 꺼져있어 동기화를 생략합니다. (추후 C 엔진 기동 시 자동 진행됨)")
    
    return jsonify({"status": "acknowledged"}), 200

# 💡 [신규 추가] 브라우저(ai_analyzing.html)가 1초마다 도메인 판별 상태를 물어보는 API
@app.route("/api/check_status", methods=["GET"])
def check_domain_status():
    domain = request.args.get("domain")
    if not domain:
        return jsonify({"status": "error"}), 400

    status_code = None
    
    # 1. 블랙리스트 / 화이트리스트 JSON 파일에서 해당 도메인의 상태 코드 스캔
    for filename in ["blacklist_addr.json", "whitelist_addr.json"]:
        if os.path.exists(filename):
            with open(filename, "r", encoding="utf-8") as f:
                data = json.load(f)
                for item in data:
                    if item.get("blacklist_domain") == domain or item.get("whitelist_domain") == domain:
                        status_code = item.get("status_code")
                        break
        if status_code:
            break

    # 2. 상태에 따른 분기 응답 (브라우저에게 전달)
    if not status_code:
        # 아직 DB(파일)에 갱신되지 않음 -> 브라우저는 계속 로딩 대기
        return jsonify({"action": "PENDING"}), 200
    elif status_code in [4, 5]:
        # 의심스런 사이트 판별 완료
        return jsonify({"action": "DOUBT"}), 200
    else:
        # 확실하게 판별된 사이트 (허용이든 차단이든)
        return jsonify({"action": "DETERMINED"}), 200

# [신규] 실시간 단건 동기화 엔드포인트
@app.route("/api/single_update", methods=["POST"])
def single_domain_update():
    data = request.json
    if not data or not data.get("domain"):
        return jsonify({"status": "error", "message": "Domain is missing"}), 400

    # 💡 [핵심 방어] 무거운 파일 입출력/소켓 통신을 빼고, 메모리에 0.001초 만에 툭 던져놓고 빠집니다.
    with single_update_lock:
        single_update_buffer.append(data)
        
    return jsonify({"status": "success"}), 200

def single_update_worker_thread():
    global total_backend_received_count
    while True:
        time.sleep(0.05)  # 0.05초 대기 (평상시 딜레이 없음)
        
        with single_update_lock:
            if not single_update_buffer:
                continue
            # 버퍼에 1개든 100개든 몽땅 복사하고 원본은 비움
            payload_to_process = single_update_buffer[:]
            single_update_buffer.clear()
        
        # --- [1] JSON 파일 일괄 갱신 (블랙/화이트 분류 후 단 1번씩만 파일 쓰기) ---
        def update_json_batch(filename, key_name, tasks):
            if not tasks: return
            file_data = []
            if os.path.exists(filename):
                with open(filename, "r", encoding="utf-8") as f:
                    try: file_data = json.load(f)
                    except: pass
            
            for task in tasks:
                action = task.get("action")
                domain = task.get("domain")
                if action == "add":
                    if not any(item.get(key_name) == domain for item in file_data):
                        file_data.append({
                            key_name: domain,
                            "status_code": task.get("status_code", 1 if key_name == "blacklist_domain" else 2),
                            "ai_score": task.get("ai_score", -1.0)
                        })
                elif action == "delete":
                    file_data = [item for item in file_data if item.get(key_name) != domain]
                    
            with open(filename, "w", encoding="utf-8") as f:
                json.dump(file_data, f, ensure_ascii=False)
        
        try:
            black_tasks = [t for t in payload_to_process if t.get("type") == "black"]
            white_tasks = [t for t in payload_to_process if t.get("type") == "white"]
            update_json_batch("blacklist_addr.json", "blacklist_domain", black_tasks)
            update_json_batch("whitelist_addr.json", "whitelist_domain", white_tasks)
        except Exception as e:
            print(f"[단건 일괄처리 에러 - JSON] {e}")

        # --- [2] C 엔진 UDS 일괄 전송 (소켓 1개로 몰아서 쏘기) ---
        try:
            client_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client_socket.connect(DOMAIN_SOCK_PATH)
            
            for task in payload_to_process:
                action = task.get("action")
                sync_type = task.get("type")
                domain = task.get("domain")
                
                if action == "add":
                    prefix = "B" if sync_type == "black" else "W"
                    status_code = task.get("status_code", 1 if sync_type == "black" else 2)
                    ai_score = task.get("ai_score", -1.0)
                    client_socket.sendall(f"{prefix}:{status_code}:{ai_score}:{domain}\n".encode("utf-8"))
                elif action == "delete":
                    prefix = "DB:" if sync_type == "black" else "DW:"
                    client_socket.sendall(f"{prefix}{domain}\n".encode("utf-8"))
                    
            client_socket.sendall(b"END\n")
            client_socket.close()
            
            total_backend_received_count += len(payload_to_process)
            print(f"📥 [스마트 단건 갱신] {len(payload_to_process)}개 일괄 방어 성공! (총 누적: {total_backend_received_count}개)")
            
        except Exception as e:
            print(f"[단건 일괄처리 에러 - UDS] {e}")

# 웹서버 백엔드(192.168.3.23)가 특정 IP 강제 인증 해제를 통보할 때 받는 곳
@app.route("/api/update_online", methods=["POST"])
def update_online_expire():
  data = request.json
  kick_host_id = data.get("kick_host_id")

  if kick_host_id:
    try:
      # C 프로그램(방화벽 엔진)으로 해당 IP의 인증 해제(DEL) UDS 신호 전송
      send_and_receive_uds(f"KICK {kick_host_id}")
      print(f"\n[PCAP 로그] 관리자 강제 인증 해제 수신: IP 192.168.2.{kick_host_id}")
      return jsonify({"status": "success"}), 200
    except Exception as e:
      print(f"[PCAP 에러] 강제 인증 해제 UDS 전송 실패: {e}")
      return jsonify({"status": "error", "message": str(e)}), 500
  else:
    return jsonify({"status": "error", "message": "kick_host_id 누락"}), 400

# 초기 db의 인증되어있는 테이블 동기화


def run_initial_sync():
  print("=== [방화벽 초기 동기화 시작] ===")

  # ==================================================
  # 1단계: 정책 동기화 (독립된 try-except)
  # ==================================================
  try:
    policy_res = requests.get(API_POLICY, timeout=3)
    if policy_res.status_code == 200:
      policy_data = policy_res.json().get("data", {})
      safe_start = policy_data.get("safe_zone_start", 9)
      safe_end = policy_data.get("safe_zone_end", 18)
      interval = policy_data.get("expire_interval", 600)

      send_and_receive_uds(f"POLICY {safe_start} {safe_end} {interval}")
      print(
          f" -> [정책 동기화 완료] 출근: {safe_start}시, 퇴근: {safe_end}시, 주기: {interval}초")
    else:
      raise Exception("API 응답 상태코드 오류")
  except Exception as e:
    # API가 없거나 에러가 나면 뻗지 않고 기본값(9, 18, 600)을 C로 쏴줍니다!
    print(f" -> [경고] 정책 API 호출 실패({e}). 기본 정책을 적용합니다.")
    send_and_receive_uds(f"POLICY 9 18 600")

  # ==================================================
  # 2단계: 기존 인증된 PC 세션 동기화 (독립된 try-except)
  # ==================================================
  try:
    session_res = requests.get(API_INITIAL_SYNC, timeout=3)
    if session_res.status_code == 200:
      active_sessions = session_res.json().get("data", [])
      success_count = 0

      for session in active_sessions:
        host_id = session["host_id"]
        mac = session["mac"]

        if mac and mac != "00:00:00:00:00:00":
          send_and_receive_uds(f"RESTORE {host_id} {mac}")
          success_count += 1
          print(f" -> [복구 전송] IP: 192.168.2.{host_id} / MAC: {mac}")

      print(f"=== [세션 동기화 완료] 총 {success_count}대 복구 ===")
    else:
      print(" -> [경고] 세션 API 응답 오류!")
  except Exception as e:
    print(f" -> [오류] 세션 동기화 중 에러 발생: {e}")


def is_c_server_alive(sock_path):
  """소켓 파일이 실제 살아있는 프로세스와 연결되어 있는지 테스트합니다."""
  if not os.path.exists(sock_path):
    return False
  try:
    # 껍데기 파일인지 확인하기 위해 살짝 찔러보기
    tester = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    tester.connect(sock_path)
    tester.close()
    return True  # 연결 성공! C 프로그램이 진짜로 살아있음
  except socket.error:
    # 파일은 있지만 연결이 거부됨 (C 프로그램이 꺼져서 남은 좀비 파일임)
    return False

# =========================================================
# [수정됨] 마스터 동기화 스레드 (부팅 시 조율 담당)
# =========================================================


def master_sync_thread():
    if os.path.exists(SYNC_WAIT_SOCKET):
        os.remove(SYNC_WAIT_SOCKET)
    sync_server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sync_server.bind(SYNC_WAIT_SOCKET)
    sync_server.listen(3) 
    
    # 💡 무한 루프 진입 (C 엔진이 부를 때마다 계속 반응함)
    while True:
        try:
            conn, _ = sync_server.accept() # 누군가 걸 때까지 여기서 영원히 숨죽여 대기
            print("\n[*] C 엔진 기동 감지! 웹 서버와 동기화를 시작합니다.")
            
            push_latest_db_state_to_c_engine()
            
            print("=== [초기/재부팅 동기화 완료] ===")
            conn.sendall(b"SYNC_DONE")
            conn.close()
        except Exception as e:
            print(f"[동기화 대기조 에러] {e}")

def send_clear_signal_to_uds():
    """C 엔진의 도메인 해시테이블 초기화 명령(CLEAR_ALL)을 로컬 UDS로 전송합니다."""
    client_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client_socket.connect(DOMAIN_SOCK_PATH)  # C 엔진과 연결된 로컬 소켓
        client_socket.sendall(b"CLEAR_ALL\n")
        print("[UDS 알림] C 엔진 해시테이블 초기화 명령(CLEAR_ALL) 전송 완료.")
        return True
    except socket.error as e:
        print(f"[도메인 UDS 에러] C 엔진 초기화 신호 연결 실패: {e}")
        return False
    finally:
        client_socket.close()

def push_latest_db_state_to_c_engine():
    global last_sync_time
    print("=== [방화벽 상태 동기화 시작] ===")
    
    while True:
        # 💡 자물쇠를 걸어서 다수의 스레드가 동시에 진입하는 것을 원천 차단
        with sync_lock:
            # 💡 [방어 핵심] 최근 10초 이내에 성공한 기록이 있다면 즉시 스킵
            if time.time() - last_sync_time < 5:
                print(" -> [스킵] 방금 전 동기화가 이미 완료되었습니다. 중복 실행을 방지합니다.")
                return True  # 아무것도 안 하고 쿨하게 스레드 종료

            try:
                # 1. 정책 동기화 (Django 서버 생사 확인 겸용)
                policy_res = requests.get(API_POLICY, timeout=3)
                
                if policy_res.status_code == 200:
                    p_data = policy_res.json().get("data", {})
                    safe_start = p_data.get('safe_zone_start', 9)
                    safe_end = p_data.get('safe_zone_end', 18)
                    interval = p_data.get('expire_interval', 600)
                    
                    send_and_receive_uds(f"POLICY {safe_start} {safe_end} {interval}")
                    
                    # 2. 세션(인증된 PC) 복구 동기화
                    session_res = requests.get(API_INITIAL_SYNC, timeout=3)
                    if session_res.status_code == 200:
                        active_sessions = session_res.json().get("data", [])

                        send_and_receive_uds("CLEAR_IPS")

                        for session in active_sessions:
                            host_id = session.get("host_id")
                            mac = session.get("mac")
                            if mac and mac != "00:00:00:00:00:00":
                                send_and_receive_uds(f"RESTORE {host_id} {mac}")

                    send_clear_signal_to_uds()
                    
                    # 3. 도메인 테이블 갱신 (화이트리스트 & 블랙리스트)
                    requests.post("http://192.168.3.23:8080/api/sync_domains", json={"sync_type": "white"}, timeout=3)
                    requests.post("http://192.168.3.23:8080/api/sync_domains", json={"sync_type": "black"}, timeout=3)
                    
                    print("=== [동기화 완벽 성공] 최신 상태가 C 엔진에 주입되었습니다! ===")
                    
                    # 💡 동기화가 완전히 끝난 현재 시간을 '마지막 성공 시간'으로 도장 쾅!
                    last_sync_time = time.time() 
                    return True  # 성공했으므로 무한 루프를 탈출하고 스레드 종료
                    
                else:
                    print(f" -> [대기] Django 서버 상태코드: {policy_res.status_code}. 5초 후 재시도...")
            
            except Exception as e:
                # API 호출 실패(Connection refused 등) 시 프로그램이 죽지 않도록 방어
                print(f" -> [연결 대기] Django 서버 오프라인(test.py 켜짐 대기 중). 5초 후 재시도...")
                
        # 💡 자물쇠를 풀고 5초간 휴식 (이때 test.py의 부팅 핑이 오면 그 스레드가 자물쇠를 선점함!)
        time.sleep(5)

@app.route("/api/update_threshold", methods=["POST"])
def update_threshold():
  data = request.json
  try:
      # ai_tool.py가 "CONFIG" 키워드로 인식하도록 조립
    msg = f"CONFIG {data['block']} {data['doubt_block']} {data['doubt_pass']}\n"

    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.connect(AI_SOCKET_PATH)
    client.sendall(msg.encode('utf-8'))
    client.close()

    print(f" -> [설정 갱신] AI 데몬으로 임계치 갱신 신호 전송 완료: {msg.strip()}")
    return jsonify({"status": "success"}), 200

  except Exception as e:
    print(f"[설정 중계 에러]: {e}")
    return jsonify({"status": "error", "message": str(e)}), 500


# 스레드 실행부
if __name__ == "__main__":
    # 1. 필수 워커 스레드
    threading.Thread(target=run_async_uds_in_background, daemon=True).start()
    threading.Thread(target=gc_uds_server, daemon=True).start()

    # 💡 [신규 추가] 스마트 단건 갱신 워커 스레드 (0.05초마다 버퍼 감시 및 일괄 처리)
    threading.Thread(target=single_update_worker_thread, daemon=True).start()

    # 2. C 엔진이 언제 켜질지(또는 재시작될지) 모르므로 상시 대기조는 무조건 배치!
    threading.Thread(target=master_sync_thread, daemon=True).start()

    # 3. 💡 네 지적대로, 현재 시스템 상황에 맞춰 터미널 메시지와 복구 액션을 명확히 분기!
    if is_c_server_alive(DOMAIN_SOCK_PATH):
        # [상황 A] Flask만 뻗었다가 다시 켜지는 상황 (C 엔진은 돌고 있음)
        print("\n[시스템 복구] C 엔진(패킷 필터)이 이미 실행 중인 것을 감지했습니다!")
        print(" -> 초기 동기화 대기를 생략하고, 즉시 최신 상태 강제 복구를 시작합니다.")
        
        # 즉각 복구 스레드 투입!
        threading.Thread(target=push_latest_db_state_to_c_engine, daemon=True).start()
    
    else:
        # 💡 [상황 B] 네가 원했던 바로 그 메시지! (전체 시스템 최초 부팅 상황)
        print(f"\n[시스템 시작] C 엔진이 꺼져있습니다. 동기화 대기({SYNC_WAIT_SOCKET})를 시작합니다...")
        
        # (별도의 액션 없음. 이미 2번에서 켜둔 master_sync_thread가 알아서 전화를 받을 것임)

    # Flask 서버 기동
    serve(app, host='0.0.0.0', port=80, threads=64)
