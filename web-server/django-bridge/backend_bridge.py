import os
import sys
import json
import urllib.request
from django.http import JsonResponse
from django.utils import timezone
from datetime import datetime
from urllib.parse import parse_qs, unquote
import django
import threading
import time
import concurrent.futures
from waitress import serve # 💡 [신규] 원시 소켓을 대체할 강력한 WSGI 서버

# =========================================================
# 1. Django 환경 설정 및 MariaDB 10.3 버전 체크 우회
# =========================================================
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'backend_pcap_test.settings')
from django.db.backends.base.base import BaseDatabaseWrapper
BaseDatabaseWrapper.check_database_version_supported = lambda self: None
django.setup()

from django.db import transaction, connection, close_old_connections
from packet_test_app.models import Employees, OnlineList, OnlineListLog, WebAccessLog, UnauthThreatLog

# =========================================================
# [설정] 연동 변수명 및 IP/포트 설정
# =========================================================

ALLOWED_IPS = ['192.168.3.243', '127.0.0.1']
HOST = '0.0.0.0'
PORT = 8080

KEY_EMP_NAME = 'emp_name'       
KEY_EMP_NUM = 'emp_number'      
KEY_CLIENT_IP = 'user_online_ip'     
KEY_CLIENT_MAC = 'user_online_mac'   
KEY_BLACKLIST_DOMAIN = 'blacklist_domain' 

PCAP_SERVER_SYNC_URL = "http://192.168.3.243/api/update_domains"
PCAP_SERVER_SYNC_ONLINE_LIST = "http://192.168.3.243/api/update_online"
PCAP_SERVER_SYNC_POLICY = "http://192.168.3.243/api/update_policy"  
WEB_SERVER_BLACKLIST_REFRESH_URL = "http://127.0.0.1:8000/api/dashboard/threat-logs/" 
PCAP_UPDATE_THRESHOLD_URL = "http://192.168.3.243/api/update_threshold"

# 💡 [신규 추가] DB 일괄 저장을 위한 버퍼 및 락
ai_domain_buffer = []
ai_domain_lock = threading.Lock()
flask_sender_pool = concurrent.futures.ThreadPoolExecutor(max_workers=10)

# =========================================================
# 백그라운드 워커 함수들
# =========================================================
def db_flush_worker_thread():
    global ai_domain_buffer
    while True:
        time.sleep(0.05) # 0.05초 단위 실시간 감시
        
        with ai_domain_lock:
            if not ai_domain_buffer:
                continue
            payload_to_db = ai_domain_buffer[:]
            ai_domain_buffer.clear()
            
        try:
            close_old_connections()
            black_data = []
            white_data = []
            flask_batch_payload = []
            
            for task in payload_to_db:
                domain = task.get("domain")
                status_code = task.get("status_code", 0)
                source = task.get("source", "AI")
                ai_score = task.get("ai_score", -1.0)
                
                if status_code in [3, 4]:
                    black_data.append((domain, source, ai_score))
                    flask_batch_payload.append({"action": "add", "type": "black", "domain": domain, "status_code": status_code, "ai_score": ai_score})
                elif status_code in [5, 6]:
                    white_data.append((domain, source, ai_score))
                    flask_batch_payload.append({"action": "add", "type": "white", "domain": domain, "status_code": status_code, "ai_score": ai_score})
            
            with connection.cursor() as cursor:
                if black_data:
                    cursor.executemany("""
                        INSERT IGNORE INTO blacklist_addr (blacklist_domain, source, ai_score, added_at)
                        VALUES (%s, %s, %s, NOW())
                    """, black_data)
                if white_data:
                    cursor.executemany("""
                        INSERT IGNORE INTO whitelist_addr (whitelist_domain, source, ai_score, added_at, is_protected)
                        VALUES (%s, %s, %s, NOW(), 0)
                    """, white_data)
                    
            print(f"  [DB 일괄 기록 완료]: 블랙 {len(black_data)}개, 화이트 {len(white_data)}개 등록")
            
            if flask_batch_payload:
                def send_to_flask(payload):
                    try:
                        payload_bytes = json.dumps({"batch": payload}).encode('utf-8')
                        req = urllib.request.Request("http://192.168.3.243/api/batch_update", data=payload_bytes, headers={'Content-Type': 'application/json'}, method='POST')
                        urllib.request.urlopen(req, timeout=3)
                    except Exception as e:
                        pass
                flask_sender_pool.submit(send_to_flask, flask_batch_payload)
                
        except Exception as e:
            print(f"[DB 일괄 처리 에러] {e}")
        finally:
            close_old_connections()

def notify_backend_startup():
    time.sleep(2) 
    try:
        req = urllib.request.Request("http://192.168.3.243/api/django_boot", method="POST")
        urllib.request.urlopen(req, timeout=2)
    except Exception:
        pass

def push_threshold_to_pcap(block, doubt_block, doubt_pass):
    payload = json.dumps({"block": block, "doubt_block": doubt_block, "doubt_pass": doubt_pass}).encode('utf-8')
    try:
        req = urllib.request.Request(PCAP_UPDATE_THRESHOLD_URL, data=payload, headers={'Content-Type': 'application/json'})
        urllib.request.urlopen(req, timeout=3)
        print("   [웹 서버 알림]: AI 임계치 변경 내역 PCAP 서버로 즉시 Push 완료")
    except Exception as e:
        print(f"   [웹 서버 푸시 실패]: {e}")

def trigger_blacklist_refresh():
    try:
        req = urllib.request.Request(WEB_SERVER_BLACKLIST_REFRESH_URL, method="GET")
        urllib.request.urlopen(req, timeout=2)
        print("   [웹 서버 알림]: 블랙리스트 접근 로그 갱신 요청 전송 완료")
    except Exception as e:
        print(f"   [웹 서버 알림 실패]: {e}")

def execute_sync_domains(sync_type="black", action=None, domain=None):
    if action and domain:
        default_status = 1 if sync_type == "black" else 2
        payload = json.dumps({
            "action": action,         
            "type": sync_type,        
            "domain": domain,
            "status_code": default_status,
            "ai_score": -1.0
        }).encode('utf-8')
        try:
            req = urllib.request.Request("http://192.168.3.243/api/single_update", data=payload, headers={'Content-Type': 'application/json'})
            urllib.request.urlopen(req, timeout=3)
            print(f"   [{sync_type.upper()} 단건 갱신 완료]: {action} -> {domain}")
            return True, 1
        except Exception as e:
            print(f"   [{sync_type.upper()} 단건 갱신 실패]: PCAP 서버 에러 ({e})")
            return False, str(e)
    else:
        domain_list = []
        try:
            with connection.cursor() as cursor:
                if sync_type == "white":
                        cursor.execute("""
                            SELECT fixed_whitelist_domain AS domain, 2 AS status_code, -1.0 AS ai_score 
                            FROM fixed_whitelist_addr
                            UNION
                            SELECT whitelist_domain AS domain, 
                                   CASE 
                                       WHEN source = 'USER' THEN 2
                                       WHEN source = 'DOUBT' THEN 5
                                       WHEN source = 'AI' THEN 6
                                       ELSE 2
                                   END AS status_code, 
                                   COALESCE(ai_score, -1.0) AS ai_score 
                            FROM whitelist_addr WHERE deleted_at IS NULL
                        """)
                else:
                    cursor.execute("""
                        SELECT fixed_blacklist_domain AS domain, 1 AS status_code, -1.0 AS ai_score 
                        FROM fixed_blacklist_addr
                        UNION
                        SELECT blacklist_domain AS domain, 
                                CASE 
                                    WHEN source = 'USER' THEN 1
                                    WHEN source = 'DOUBT' THEN 4
                                    WHEN source = 'AI' THEN 3
                                    ELSE 1
                                END AS status_code, 
                                COALESCE(ai_score, -1.0) AS ai_score 
                        FROM blacklist_addr WHERE deleted_at IS NULL
                    """)
                active_domains = cursor.fetchall()
                domain_list = [{"domain": row[0], "status_code": row[1], "ai_score": float(row[2])} for row in active_domains]
        except Exception as e:
            print(f"   [{sync_type.upper()} DB 조회 에러 (무시됨)]: {e}")

        payload = json.dumps({"sync_type": sync_type, "domains": domain_list}).encode('utf-8')
        try:
            req = urllib.request.Request(PCAP_SERVER_SYNC_URL, data=payload, headers={'Content-Type': 'application/json'})
            urllib.request.urlopen(req, timeout=3)
            print(f"   [{sync_type.upper()} 최초(전체) 동기화 완료]: DB 데이터 {len(domain_list)}개 전송")
            return True, len(domain_list)
        except Exception as e:
            print(f"   [{sync_type.upper()} 최초(전체) 동기화 실패]: PCAP 서버 에러 ({e})")
            return False, str(e)

# =========================================================
# 유틸리티 함수 (파싱)
# =========================================================
def parse_request_body(body_str):
    body_str = body_str.strip()
    data = {}
    if not body_str: return data
    if body_str.startswith('{'):
        try: data = json.loads(body_str)
        except json.JSONDecodeError: pass
    elif '=' in body_str:
        parsed_qs = parse_qs(body_str)
        data = {k: v[0] for k, v in parsed_qs.items()}
    elif ',' in body_str:
        parts = [p.strip() for p in body_str.split(',')]
        if len(parts) >= 2:
            data[KEY_EMP_NUM] = parts[0]
            data[KEY_EMP_NAME] = parts[1]
        if len(parts) >= 3: data[KEY_CLIENT_IP] = parts[2]
        if len(parts) >= 4: data[KEY_CLIENT_MAC] = parts[3]
        if len(parts) >= 5: data[KEY_BLACKLIST_DOMAIN] = parts[4] 
    return data

# =========================================================
# 💡 핵심: Waitress WSGI 애플리케이션 (기존 원시소켓 100% 대체)
# =========================================================
def django_wsgi_app(environ, start_response):
    close_old_connections()
    
    # 1. IP 검증
    client_ip = environ.get('REMOTE_ADDR', '')
    if client_ip not in ALLOWED_IPS:
        print(f"  [경고] 미인가 IP 차단됨: {client_ip}")
        start_response('403 Forbidden', [('Content-Type', 'application/json')])
        return [b'{"error": "Forbidden IP"}']

    method = environ.get('REQUEST_METHOD', 'GET')
    path = environ.get('PATH_INFO', '/')
    
    # 2. 바디 읽기 (단편화 안 됨)
    body_str = ""
    try:
        content_length = int(environ.get('CONTENT_LENGTH', 0))
        if content_length > 0:
            body_str = environ['wsgi.input'].read(content_length).decode('utf-8')
    except Exception:
        pass

    # 3. 파싱 (기존 로직 유지)
    parsed = parse_request_body(body_str)
    
    raw_name = parsed.get(KEY_EMP_NAME) or parsed.get('name')
    raw_num = parsed.get(KEY_EMP_NUM) or parsed.get('employee_number')
    user_online_ip = parsed.get(KEY_CLIENT_IP)
    user_online_mac = parsed.get(KEY_CLIENT_MAC, "00:00:00:00:00:00")
    blacklist_domain = parsed.get(KEY_BLACKLIST_DOMAIN) or parsed.get('domain')

    def send_response(status_code, data):
        status = '200 OK' if status_code == 200 else (
            '403 Forbidden' if status_code == 403 else (
            '404 Not Found' if status_code == 404 else (
            '400 Bad Request' if status_code == 400 else '500 Internal Server Error'
            )))
        start_response(status, [('Content-type', 'application/json; charset=utf-8')])
        return [json.dumps(data, ensure_ascii=False).encode('utf-8')]

    try:
        # [신규] API화된 훈련 데이터 전송 경로
        if path == '/api/training_data':
            print("[DB 조회] AI 엔진에서 학습 데이터 전송을 요청했습니다.")
            with connection.cursor() as cursor:
                cursor.execute("SELECT fixed_whitelist_domain FROM fixed_whitelist_addr")
                white_list = [row[0] for row in cursor.fetchall()]
                cursor.execute("SELECT fixed_blacklist_domain FROM fixed_blacklist_addr")
                black_list = [row[0] for row in cursor.fetchall()]
            print(f" -> 성공적으로 전송 완료 (화이트: {len(white_list)}개, 블랙: {len(black_list)}개)")
            return send_response(200, {"white": white_list, "black": black_list})

        # ---------------------------------------------------------
        # (이하 기존 비즈니스 로직 복구 영역)
        # ---------------------------------------------------------
        if path.startswith('/api/sync_domains'):
            sync_type = parsed.get("sync_type")
            action = parsed.get("action") 
            domain = parsed.get("domain") 
            success, result = execute_sync_domains(sync_type, action, domain)
            res = {"is_sync_success": True, "count": result, "type": sync_type, "action": action} if success else {"is_sync_success": False, "error": result}
            return send_response(200, res)

        if path.startswith('/api/logout'):
            if not user_online_ip:
                return send_response(200, {"is_logout": False, "message": "IP 정보가 제공되지 않았습니다."})
            target_online_ip = int(user_online_ip)
            if user_online_mac and user_online_mac != "00:00:00:00:00:00":
                deleted_cnt, _ = OnlineList.objects.filter(online_ip=target_online_ip, online_mac_addr=user_online_mac).delete()
            else:
                deleted_cnt, _ = OnlineList.objects.filter(online_ip=target_online_ip).delete()
            print(f"[내부망 로그아웃/만료 완료]: IP({target_online_ip}) 세션 제거됨 (삭제된 행: {deleted_cnt})")
            return send_response(200, {"is_logout": True, "deleted_count": deleted_cnt})

        if path.startswith("/api/verify"):
            emp_name = unquote(str(raw_name).strip()) if raw_name else ""
            emp_num = int(raw_num) if raw_num is not None else -1
            user_online_ip = int(str(user_online_ip).strip())
            user_online_mac = str(user_online_mac).strip() if user_online_mac else "UNKNOWN" 
            print(f"  [요청 정보]: 사번={emp_num}, 이름='{emp_name}', 접속IP='{user_online_ip}', 접속MAC='{user_online_mac}'")

            employee = Employees.objects.filter(employee_number=emp_num, name=emp_name, deleted_at__isnull=True).first()
            if employee:
                status_val = getattr(employee, "status_code_id", getattr(employee, "status_code", 10))
                current_status = int(status_val) if status_val is not None else 10

                if current_status == 30:
                    print(f"  [차단 계정 접근 시도]: 사번 {emp_num}은(는) 밴(Ban) 상태입니다.")
                    return send_response(200, {"is_valid": False, "reason": "banned", "message": "사내 보안 정책 위반으로 네트워크 접속이 제한되었습니다."})
                else:
                    kick_host_id = None 
                    with transaction.atomic():
                        existing_session = OnlineList.objects.filter(employee_id=emp_num).first()
                        if existing_session:
                            kick_host_id = existing_session.online_ip
                            print(f"  [중복 접속 처리]: 사번 {emp_num} 기존 IP({kick_host_id}) 밀어내기 진행.")
                            existing_session.online_ip = user_online_ip
                            existing_session.online_mac_addr = user_online_mac
                            existing_session.save()
                        else:
                            OnlineList.objects.create(employee_id=emp_num, online_ip=user_online_ip, online_mac_addr=user_online_mac)
                        with connection.cursor() as cursor:
                            cursor.execute("INSERT INTO online_list_log (employee_id, online_ip, online_mac_addr) VALUES (%s, %s, %s)", [emp_num, user_online_ip, user_online_mac])
                    print(f"  [로그인 성공]: 사번 {emp_num}('{emp_name}') 접속 및 로그 기록 완료")
                    return send_response(200, {"is_valid": True, "kick_host_id": kick_host_id})
            else:
                print(f"  [검증 실패]: 이름과 사번이 일치하는 현직 사원이 아닙니다.")
                return send_response(200, {"is_valid": False})

        if method == "GET" and path.startswith('/api/active_sessions'):
            active_sessions = OnlineList.objects.all()
            session_list = [{"host_id": s.online_ip, "mac": s.online_mac_addr, "login_time": int(s.login_time.timestamp())} for s in active_sessions]
            return send_response(200, {"status": "success", "count": len(session_list), "data": session_list})

        if method == "GET" and path.startswith('/api/policy'):
            with connection.cursor() as cursor:
                cursor.execute("SELECT work_start_time, work_end_time, waiting_time FROM eqp_run_time ORDER BY eqp_run_time_id DESC LIMIT 1")
                row = cursor.fetchone()
            if row:
                start_h = int(str(row[0]).split(':')[0]) 
                end_h = int(str(row[1]).split(':')[0])      
                w_parts = str(row[2]).split(':')
                interval_sec = int(w_parts[0]) * 3600 + int(w_parts[1]) * 60 + int(w_parts[2])
            else:
                start_h, end_h, interval_sec = 9, 18, 600
            print(f"  [정책 조회 성공]: DB연동 완료 (출근:{start_h}시, 퇴근:{end_h}시, 주기:{interval_sec}초)")
            return send_response(200, {"status": "success", "data": {"safe_zone_start": start_h, "safe_zone_end": end_h, "expire_interval": interval_sec}})

        if method == "GET" and path.startswith('/api/get_ai_thresholds'):
            with connection.cursor() as cursor:
                cursor.execute("SELECT black_limit, black_doubt_limit, white_doubt_limit FROM ai_threshold_config ORDER BY updated_at DESC LIMIT 1")
                row = cursor.fetchone()
            if row:
                res = {"status": "success", "block": float(row[0]), "doubt_block": float(row[1]), "doubt_pass": float(row[2])}
            else:
                res = {"status": "success", "block": 85.0, "doubt_block": 50.0, "doubt_pass": 15.0}
            print(f"  [AI 임계치 조회 성공]: {res['block']} / {res['doubt_block']} / {res['doubt_pass']}")
            return send_response(200, res)

        if method == "POST" and path.startswith('/api/add_ai_domain'):
            domains_list = parsed.get("domains", [])
            if domains_list:
                with ai_domain_lock:
                    ai_domain_buffer.extend(domains_list)
                return send_response(200, {"status": "success"})
            return send_response(400, {"status": "error", "message": "No domains in batch"})
        
        if method == "POST" and path.startswith('/api/sync_policy'):
            with connection.cursor() as cursor:
                cursor.execute("SELECT work_start_time, work_end_time, waiting_time FROM eqp_run_time ORDER BY eqp_run_time_id DESC LIMIT 1")
                row = cursor.fetchone()
            if row:
                start_h = int(str(row[0]).split(':')[0])
                end_h = int(str(row[1]).split(':')[0])
                w_parts = str(row[2]).split(':')
                interval_sec = int(w_parts[0]) * 3600 + int(w_parts[1]) * 60 + int(w_parts[2])
            else:
                start_h, end_h, interval_sec = 9, 18, 600

            payload = json.dumps({"safe_zone_start": start_h, "safe_zone_end": end_h, "expire_interval": interval_sec}).encode('utf-8')
            req = urllib.request.Request(PCAP_SERVER_SYNC_POLICY, data=payload, headers={'Content-Type': 'application/json'}, method='POST')
            urllib.request.urlopen(req, timeout=3)
            print(f"  [실시간 정책 통보 완료]: PCAP 서버로 전송 성공 (출근 {start_h}시, 퇴근 {end_h}시, 주기 {interval_sec}초)")
            return send_response(200, {"status": "success", "message": "Policy synced to PCAP"})

        if method == "POST" and path.startswith('/api/update_ai_threshold'):
            with connection.cursor() as cursor:
                cursor.execute("SELECT black_limit, black_doubt_limit, white_doubt_limit FROM ai_threshold_config ORDER BY updated_at DESC LIMIT 1")
                row = cursor.fetchone()
            if row:
                block, doubt_block, doubt_pass = float(row[0]), float(row[1]), float(row[2])
                payload = json.dumps({"block": block, "doubt_block": doubt_block, "doubt_pass": doubt_pass}).encode('utf-8')
                req = urllib.request.Request(PCAP_UPDATE_THRESHOLD_URL, data=payload, headers={'Content-Type': 'application/json'}, method='POST')
                urllib.request.urlopen(req, timeout=3)
                print(f"  [AI 임계치 실시간 통보 완료]: PCAP 서버로 전송 성공 ({block} / {doubt_block} / {doubt_pass})")
                return send_response(200, {"status": "success", "message": "Threshold synced to PCAP"})
            return send_response(500, {"status": "error", "message": "DB에 설정된 임계치가 없습니다."})

        if method == "POST" and path.startswith('/api/expire_user'):
            kick_host_id = parsed.get("kick_host_id")
            emp_id = parsed.get("emp_id")
            if kick_host_id:
                payload = json.dumps({"kick_host_id": kick_host_id}).encode('utf-8')
                req = urllib.request.Request(PCAP_SERVER_SYNC_ONLINE_LIST, data=payload, headers={'Content-Type': 'application/json'}, method="POST")
                urllib.request.urlopen(req, timeout=3)
                print(f"  [퇴출 신호 토스 완료]: ID-> {emp_id}, IP-> 192.168.2.{kick_host_id}")
                return send_response(200, {"status": "success", "message": "PCAP 서버로 토스 성공"})
            return send_response(400, {"status": "error", "error": "kick_host_id 누락"})

        # =================================================================
        # [라우팅 A] 순수 정상 웹 접속 로그 (미지 도메인/일반 차단 포함)
        # =================================================================
        if method == "POST" and path.startswith('/api/web_access_log'):
            target_domain = parsed.get('target_url')
            client_ip_str = parsed.get('client_ip')
            access_flag = parsed.get('access_flag', '정상')
            ai_status_code = parsed.get('ai_status_code', 0)
            ai_score = parsed.get('ai_score', -1.0)
            
            if client_ip_str and target_domain:
                target_online_ip = int(str(client_ip_str).strip().split('.')[-1])
                
                # DB 로그인 명부 조회
                is_currently_online = OnlineList.objects.filter(online_ip=target_online_ip).exists()
                active_session = OnlineListLog.objects.filter(online_ip=target_online_ip).last()
                
                if is_currently_online and active_session:
                    # 💡 [Case 1] 로그인한 사원 (인가자)
                    # 정상 통신이든, DGA(좀비 감염) 통신이든 사번 추적을 위해 web_access_log에 적재
                    with connection.cursor() as cursor:
                        cursor.execute(
                            "INSERT INTO web_access_log (online_list_log_id, target_url, access_flag, ai_score, ai_status_code) VALUES (%s, %s, %s, %s, %s)",
                            [active_session.online_list_log_id, target_domain, access_flag, ai_score, ai_status_code]
                        )
                    
                    if access_flag == "DGA의심":
                        print(f"  🚨 [내부자 감염 경보!]: 사번 {active_session.employee_id} (IP .{target_online_ip})에서 DGA(가짜 도메인) 통신 감지! -> {target_domain}")
                    else:
                        print(f"  [웹 접속 로그]: IP .{target_online_ip} (사번: {active_session.employee_id}) -> '{target_domain}' ({access_flag})")
                        if access_flag == "차단": trigger_blacklist_refresh()
                        
                    return send_response(200, {"is_logged": True, "employee_id": active_session.employee_id})
                
                else:
                    # 💡 [Case 2] 로그인하지 않은 PC (미인가자)
                    if access_flag == "DGA의심":
                        # 미인가자의 악성 공격! -> unauth_threat_log로 강제 유배
                        try:
                            UnauthThreatLog.objects.create(
                                ip_address=client_ip_str,
                                mac_address="UNKNOWN", 
                                threat_type="DGA_NXDOMAIN",
                                target_info=target_domain,
                                action_taken="DETECTED"
                            )
                            print(f"  🆘 [외부자 공격 방어]: 미인증 단말({client_ip_str})의 DGA 공격을 위협 테이블로 격리 적재했습니다. -> {target_domain}")
                        except Exception as e:
                            print(f"  [위협 적재 에러]: {e}")
                            
                        return send_response(200, {"is_logged": False, "redirected_to_threat": True})
                    
                    else:
                        # 미인가자의 일반 평범한 접속 시도는 그냥 드랍(무시)
                        return send_response(200, {"is_logged": False, "error": "Unauthenticated normal traffic dropped"})
                        
            return send_response(200, {"is_logged": False, "error": "Missing ip or url"})
        
        # =================================================================
        # [라우팅 B] 미인증/악성 단말의 보안 위협 로그 전용 (DGA, MAC위조 등)
        # =================================================================      
        if method == "POST" and path.startswith('/api/unauth_threat_log'):
            try:
                ip_addr = parsed.get('ip_address', '0.0.0.0')
                mac_addr = parsed.get('mac_address', '00:00:00:00:00:00')
                threat_type = parsed.get('threat_type', 'UNKNOWN_THREAT')
                target_info = parsed.get('target_info', '')
                action_taken = parsed.get('action_taken', 'BLOCKED')

                with transaction.atomic():
                    # 1) 2번 탭 관제용 통합 위협 테이블 적재
                    UnauthThreatLog.objects.create(
                        ip_address=ip_addr,
                        mac_address=mac_addr,
                        threat_type=threat_type,
                        target_info=target_info,
                        action_taken=action_taken
                    )

                    # 2) MAC 스푸핑이면 Slack/Discord 경보 및 사원 보안 점수용 테이블에도 원자적 동시 적재
                    if threat_type == "MAC_SPOOFING" and ip_addr and mac_addr:
                        target_online_ip = int(str(ip_addr).strip().split('.')[-1])
                        active_session = OnlineListLog.objects.filter(
                            online_ip=target_online_ip
                        ).order_by('-online_list_log_id').first()

                        if active_session:
                            with connection.cursor() as cursor:
                                cursor.execute(
                                    "INSERT INTO online_ip_mac_mismatch_log (online_list_log_id, mismatch_mac_addr) VALUES (%s, %s)",
                                    [active_session.online_list_log_id, mac_addr]
                                )

                print(f"  🚨 [보안 위협 적재]: {threat_type} 방어 성공 -> 출발지: {ip_addr}, 타겟: {target_info}")
                return send_response(200, {"is_logged": True})
            except Exception as e:
                print(f"  [위협 적재 에러]: {e}")
                return send_response(500, {"error": str(e)})

        if method == "POST" and path.startswith('/api/mac_mismatch_log'):
            client_ip_str = parsed.get("client_ip")
            mismatch_mac_str = parsed.get("mismatch_mac_addr")
            if client_ip_str and mismatch_mac_str:
                target_online_ip = int(str(client_ip_str).strip().split('.')[-1])
                active_session = OnlineListLog.objects.filter(
                    online_ip=target_online_ip
                ).last()
                if active_session:
                    with connection.cursor() as cursor:
                        cursor.execute(
                            "INSERT INTO online_ip_mac_mismatch_log (online_list_log_id, mismatch_mac_addr) VALUES (%s, %s)",
                            [active_session.online_list_log_id, mismatch_mac_str]
                        )
                    print(f"  [MAC 위조 로그]: IP {target_online_ip} (사번: {active_session.employee_id}) -> 위조 MAC: '{mismatch_mac_str}' 감지 기록 완료")
                    return send_response(200, {"is_logged": True, "employee_id": active_session.employee_id})
                print(f"  [MAC 위조 로그 실패]: 매핑되는 활성 세션 없음.")
                return send_response(200, {"is_logged": False, "error": "No matching session log"})
            return send_response(200, {"is_logged": False, "error": "Missing IP or MAC Address"})

        print(f"  [에러] 지원하지 않는 API 요청: {method} {path}")
        return send_response(404, {"error": "Not Found"})

    except Exception as e:
        print(f"[API 라우팅 내부 에러]: {e}")
        return send_response(500, {"status": "error", "message": str(e)})
    finally:
        # 💡 [신규 추가] 응답을 보낸 후 DB 커넥션을 확실하게 닫아줍니다.
        close_old_connections()

# =========================================================
# 실행부 (Waitress 구동)
# =========================================================
if __name__ == "__main__":
    print(f"=========================================================")
    print(f" [PCAP 인증 및 동기화 서버 구동] 포트: {PORT} (Waitress WSGI 적용)")
    print(f"=========================================================")
    
    threading.Thread(target=notify_backend_startup, daemon=True).start()
    threading.Thread(target=db_flush_worker_thread, daemon=True).start()

    # 💡 Waitress 엔진이 64개의 스레드로 무장하고 트래픽을 견고하게 받아냅니다!
    serve(django_wsgi_app, host=HOST, port=PORT, threads=64)