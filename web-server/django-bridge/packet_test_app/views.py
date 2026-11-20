import json
import urllib.request
from datetime import date
from urllib.parse import parse_qs
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.db import connection, transaction

# =========================================================
# [설정] 프론트엔드(웹서버) 연동 Key 이름 정의
# =========================================================
KEY_EMP_ID = 'employee_id'
KEY_PASSWORD = 'password'
KEY_NEW_PASSWORD = 'new_password'
KEY_MEMBER_ID = 'member_id'
KEY_NAME = 'name'
KEY_EMAIL = 'email'
KEY_PHONE = 'phone_number'
KEY_JUMIN = 'jumin_no'
KEY_ADDRESS = 'address'
KEY_DOMAIN = 'no_access_domain'


def parse_body(request):
    """JSON 및 HTML Form 데이터를 모두 파싱하는 헬퍼 함수"""
    if not request.body:
        return {}
    body_str = request.body.decode('utf-8', errors='ignore').strip()
    if body_str.startswith('{'):
        try:
            return json.loads(body_str)
        except json.JSONDecodeError:
            return {}
    elif '=' in body_str:
        parsed_qs = parse_qs(body_str)
        return {k: v[0] for k, v in parsed_qs.items()}
    return {}


def trigger_pcap_sync():
    """도메인 변경 시 로컬 pcap_chacker.py(8080)에 동기화 신호 전송"""
    try:
        urllib.request.urlopen("http://127.0.0.1:8080/api/sync_domains", timeout=2)
    except Exception as e:
        print(f"[경고] pcap_chacker 동기화 신호 전송 실패: {e}")


# =========================================================
# PART 1. 인증 및 가입 관리 API
# =========================================================

@csrf_exempt
def auth_login(request):
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST 요청만 허용됩니다.'}, status=405)

    data = parse_body(request)
    emp_id = (data.get(KEY_EMP_ID) or data.get('emp_id') or '').strip()
    pw = data.get(KEY_PASSWORD, '').strip()

    with connection.cursor() as cursor:
        cursor.execute("""
            SELECT employee_number, employee_id, name, is_manager 
            FROM employees 
            WHERE employee_id = %s AND password = %s AND deleted_at IS NULL
        """, [emp_id, pw])
        row = cursor.fetchone()

    if row:
        is_mgr = bool(row[3])
        return JsonResponse({
            'status': 'success',
            'user': {
                'emp_num': row[0],
                'emp_code': f"EMP-{row[0]:04d}",
                'emp_id': row[1],
                'employee_id': row[1],
                'name': row[2],
                'is_manager': is_mgr,
                'role': '관리자' if is_mgr else '일반',
                'department': '보안1팀' if is_mgr else '보안관제팀'
            }
        })
    return JsonResponse({'status': 'fail', 'message': '등록되지 않은 아이디이거나 비밀번호가 일치하지 않습니다.'}, status=401)


@csrf_exempt
def auth_me(request):
    data = parse_body(request)
    emp_id = (data.get(KEY_EMP_ID) or data.get('emp_id') or '').strip()

    with connection.cursor() as cursor:
        cursor.execute("""
            SELECT employee_number, employee_id, name, email, phone_number, address, is_manager 
            FROM employees 
            WHERE employee_id = %s AND deleted_at IS NULL
        """, [emp_id])
        row = cursor.fetchone()

    if row:
        is_mgr = bool(row[6])
        return JsonResponse({
            'status': 'success',
            'data': {
                'emp_code': f"EMP-{row[0]:04d}",
                'employee_id': row[1],
                'emp_id': row[1],
                'name': row[2],
                'email': row[3],
                'phone_number': row[4],
                'address': row[5],
                'role': '관리자' if is_mgr else '일반',
                'department': '보안1팀' if is_mgr else '보안관제팀'
            }
        })
    return JsonResponse({'status': 'error', 'message': '사원 정보를 찾을 수 없습니다.'}, status=404)


@csrf_exempt
def api_change_password(request):
    data = parse_body(request)
    emp_id = (data.get(KEY_EMP_ID) or data.get('emp_id') or '').strip()
    new_pw = (data.get(KEY_NEW_PASSWORD) or data.get(KEY_PASSWORD) or '').strip()

    if not emp_id or not new_pw:
        return JsonResponse({'status': 'error', 'message': '아이디와 새 비밀번호를 모두 입력해주세요.'}, status=400)

    with connection.cursor() as cursor:
        cursor.execute("""
            UPDATE employees 
            SET password = %s 
            WHERE employee_id = %s AND deleted_at IS NULL
        """, [new_pw, emp_id])

    return JsonResponse({'status': 'success', 'message': '비밀번호가 성공적으로 변경되었습니다.'})


@csrf_exempt
def auth_check_duplicate(request):
    data = parse_body(request)
    field = data.get('field', '').strip()
    value = data.get('value', '').strip()

    field_map = {
        'member_id': ('member_id', 'employee_id', '이미 사용 중인 아이디입니다.'),
        'email': ('email', 'email', '이미 등록된 이메일입니다.'),
        'phone_number': ('phone_number', 'phone_number', '이미 등록된 전화번호입니다.'),
        'jumin_no': ('jumin_no', 'jumin_no', '이미 등록된 주민번호입니다.')
    }

    if field not in field_map:
        return JsonResponse({'is_duplicate': False})

    pm_col, emp_col, msg = field_map[field]

    with connection.cursor() as cursor:
        cursor.execute(f"SELECT 1 FROM prospective_members WHERE {pm_col} = %s", [value])
        in_pm = cursor.fetchone() is not None

        cursor.execute(f"SELECT 1 FROM employees WHERE {emp_col} = %s", [value])
        in_emp = cursor.fetchone() is not None

    if in_pm or in_emp:
        return JsonResponse({'is_duplicate': True, 'message': msg})
    return JsonResponse({'is_duplicate': False})


@csrf_exempt
def auth_apply(request):
    data = parse_body(request)
    email = data.get(KEY_EMAIL, '').strip()
    member_id = (data.get(KEY_MEMBER_ID) or (email.split('@')[0] if '@' in email else '')).strip()
    password = data.get(KEY_PASSWORD, '').strip()
    name = data.get(KEY_NAME, '').strip()
    phone = (data.get(KEY_PHONE) or data.get('phone') or '').replace('-', '').strip()
    address = (data.get(KEY_ADDRESS) or data.get('department') or '미기재').strip()
    jumin = (data.get(KEY_JUMIN) or '0000000000000').replace('-', '').strip()

    try:
        with connection.cursor() as cursor:
            cursor.execute("""
                INSERT INTO prospective_members 
                (member_id, password, name, email, address, phone_number, jumin_no, date_of_request)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """, [member_id, password, name, email, address, phone, jumin, date.today().strftime('%Y-%m-%d')])
        return JsonResponse({'status': 'success', 'requested_id': member_id}, status=201)
    except Exception as e:
        return JsonResponse({'status': 'error', 'message': str(e)}, status=400)


@csrf_exempt
def auth_pending(request):
    with connection.cursor() as cursor:
        cursor.execute("""
            SELECT member_id, name, phone_number, email, address, date_of_request 
            FROM prospective_members 
            ORDER BY date_of_request DESC
        """)
        rows = cursor.fetchall()

    result = [{
        'id': idx + 1,
        'member_id': r[0],
        'name': r[1],
        'phone_number': r[2],
        'phone': r[2],
        'email': r[3],
        'department': r[4] if r[4] else '보안개발실',
        'status': '대기',
        'date_of_request': str(r[5]) if r[5] else ''
    } for idx, r in enumerate(rows)]
    return JsonResponse(result, safe=False)


@csrf_exempt
def auth_approve(request):
    data = parse_body(request)
    member_id = (data.get(KEY_MEMBER_ID) or data.get('id') or '').strip()

    try:
        with transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT member_id, password, name, email, address, phone_number, jumin_no 
                    FROM prospective_members WHERE member_id = %s
                """, [member_id])
                row = cursor.fetchone()

                if not row:
                    return JsonResponse({'status': 'error', 'message': '대기자 정보를 찾을 수 없습니다.'}, status=404)

                cursor.execute("""
                    INSERT INTO employees 
                    (employee_id, password, name, email, address, phone_number, jumin_no, hire_date, is_manager, deleted_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 0, NULL)
                """, [row[0], row[1], row[2], row[3], row[4], row[5], row[6], date.today().strftime('%Y-%m-%d')])

                cursor.execute("DELETE FROM prospective_members WHERE member_id = %s", [member_id])

        return JsonResponse({
            'status': 'success',
            'message': '가입이 승인되어 정직원으로 등록되었습니다.',
            'company_email': f"{row[0]}@GT.co.kr"
        })
    except Exception as e:
        return JsonResponse({'status': 'error', 'message': str(e)}, status=500)


@csrf_exempt
def auth_reject(request):
    data = parse_body(request)
    member_id = data.get(KEY_MEMBER_ID, '').strip()

    with connection.cursor() as cursor:
        cursor.execute("DELETE FROM prospective_members WHERE member_id = %s", [member_id])

    return JsonResponse({'status': 'success', 'message': '가입 요청이 거절 및 삭제되었습니다.'})


# =========================================================
# PART 2. 사원 정보 관리 및 전사 조직도 API
# =========================================================

@csrf_exempt
def employees_list(request):
    with connection.cursor() as cursor:
        cursor.execute("""
            SELECT employee_number, employee_id, name, jumin_no, email, phone_number, address, is_manager 
            FROM employees 
            WHERE deleted_at IS NULL 
            ORDER BY employee_number ASC
        """)
        rows = cursor.fetchall()

    result = [{
        'emp_code': f"EMP-{r[0]:04d}",
        'employee_id': r[1],
        'name': r[2],
        'jumin_no': r[3],
        'email': r[4],
        'phone_number': r[5],
        'address': r[6],
        'role': '관리자' if r[7] else '일반'
    } for r in rows]
    return JsonResponse(result, safe=False)


@csrf_exempt
def employees_update(request):
    data = parse_body(request)
    emp_id = data.get(KEY_EMP_ID, '').strip()
    phone = data.get(KEY_PHONE, '').strip()
    address = data.get(KEY_ADDRESS, '').strip()

    with connection.cursor() as cursor:
        cursor.execute("""
            UPDATE employees 
            SET phone_number = %s, address = %s 
            WHERE employee_id = %s AND deleted_at IS NULL
        """, [phone, address, emp_id])

    return JsonResponse({'status': 'success', 'message': '수정되었습니다.'})


@csrf_exempt
def employees_delete(request):
    data = parse_body(request)
    emp_id = data.get(KEY_EMP_ID, '').strip()
    today_str = date.today().strftime('%Y-%m-%d')

    with connection.cursor() as cursor:
        cursor.execute("UPDATE employees SET deleted_at = %s WHERE employee_id = %s", [today_str, emp_id])

    return JsonResponse({'is_success': True, 'status': 'success', 'message': '임시 삭제 처리되었습니다.'})


@csrf_exempt
def api_org_chart_users(request):
    with connection.cursor() as cursor:
        cursor.execute("""
            SELECT name, is_manager 
            FROM employees 
            WHERE deleted_at IS NULL 
            ORDER BY employee_number ASC 
            LIMIT 20
        """)
        rows = cursor.fetchall()

    sec_team1 = []
    sec_team2 = []
    for idx, r in enumerate(rows):
        pos = '팀장' if r[1] else ('선임연구원' if idx % 2 == 0 else '연구원')
        if idx % 2 == 0:
            sec_team1.append({'name': r[0], 'position': pos})
        else:
            sec_team2.append({'name': r[0], 'position': pos})

    org_data = {
        'name': '이대표', 'position': '대표이사',
        'children': [
            {
                'name': '김보안', 'position': '보안개발실장', 'deptName': '보안개발실',
                'children': [
                    {'deptName': '보안1팀', 'members': sec_team1 or [{'name': '윤두상', 'position': '팀장'}]},
                    {'deptName': '보안관제팀', 'members': sec_team2 or [{'name': '강네트', 'position': '팀장'}]}
                ]
            },
            {
                'name': '박경영', 'position': '경영지원실장', 'deptName': '경영지원실',
                'children': [
                    {'deptName': '인사팀', 'members': [{'name': '홍길동', 'position': '팀장'}, {'name': '이노무', 'position': '대리'}]},
                    {'deptName': '영업팀', 'members': [{'name': '이영업', 'position': '팀장'}, {'name': '정매출', 'position': '과장'}]}
                ]
            }
        ]
    }
    return JsonResponse(org_data)


# =========================================================
# PART 3. 차단 정책 및 방화벽 룰 관리 API
# =========================================================

@csrf_exempt
def policies_blocklist(request):
    with connection.cursor() as cursor:
        cursor.execute("SELECT no_access_domain FROM no_access_addr WHERE deleted_at IS NULL")
        rows = cursor.fetchall()

    result = [{
        'no_access_domain': r[0],
        'no_access_ip': '-'
    } for r in rows]
    return JsonResponse(result, safe=False)


@csrf_exempt
def policies_add(request):
    data = parse_body(request)
    req_domain = (data.get(KEY_DOMAIN) or data.get('domain_url') or data.get('src_ip') or '').strip()

    if not req_domain:
        return JsonResponse({'is_success': False, 'message': '도메인 주소가 누락되었습니다.'}, status=400)

    with connection.cursor() as cursor:
        cursor.execute("SELECT deleted_at FROM no_access_addr WHERE no_access_domain = %s", [req_domain])
        row = cursor.fetchone()

        if row:
            if row[0] is None:
                return JsonResponse({'is_success': False, 'message': '이미 활성화된 차단 도메인입니다.'}, status=400)
            else:
                cursor.execute("UPDATE no_access_addr SET deleted_at = NULL WHERE no_access_domain = %s", [req_domain])
        else:
            cursor.execute("INSERT INTO no_access_addr (no_access_domain) VALUES (%s)", [req_domain])

    trigger_pcap_sync()
    return JsonResponse({'is_success': True, 'status': 'success'}, status=201)


@csrf_exempt
def policies_remove(request):
    data = parse_body(request)
    req_domain = (data.get(KEY_DOMAIN) or data.get('domain_url') or '').strip()

    if not req_domain:
        return JsonResponse({'is_success': False, 'message': '도메인 주소가 누락되었습니다.'}, status=400)

    with connection.cursor() as cursor:
        cursor.execute("SELECT deleted_at FROM no_access_addr WHERE no_access_domain = %s", [req_domain])
        row = cursor.fetchone()

        if not row:
            return JsonResponse({'is_success': False, 'message': '등록되지 않은 도메인입니다.'}, status=400)
        elif row[0] is not None:
            return JsonResponse({'is_success': False, 'message': '이미 임시 삭제된 도메인입니다.'}, status=400)
        else:
            today_str = date.today().strftime('%Y-%m-%d')
            cursor.execute("UPDATE no_access_addr SET deleted_at = %s WHERE no_access_domain = %s", [today_str, req_domain])

    trigger_pcap_sync()
    return JsonResponse({'is_success': True, 'status': 'success'})


@csrf_exempt
def api_firewall_rules(request):
    with connection.cursor() as cursor:
        cursor.execute("SELECT no_access_domain FROM no_access_addr WHERE deleted_at IS NULL")
        rows = cursor.fetchall()

    rules = [
        {'id': 1, 'type': 'Inbound', 'src_ip': '192.168.1.0/24', 'dest_port': '80, 443, 8000', 'action': 'ACCEPT', 'reason': '사내망 인트라넷 웹 서비스 허용'},
        {'id': 2, 'type': 'Inbound', 'src_ip': 'ANY', 'dest_port': '22', 'action': 'DROP', 'reason': '외부 비인가 SSH 접근 차단'}
    ]
    for idx, r in enumerate(rows, start=3):
        rules.append({
            'id': idx,
            'type': 'Outbound',
            'src_ip': r[0],
            'dest_port': '80, 443',
            'action': 'DROP',
            'reason': '유해 도메인 블랙리스트 정책 차단 (PCAP 연동)'
        })
    return JsonResponse(rules, safe=False)


# =========================================================
# PART 4. 대시보드, SOC 패킷 관제, IT 자산 관리 API (IP 4번째 자리 숫자 그대로 반환)
# =========================================================

@csrf_exempt
def dashboard_online(request):
    """GET /dashboard/online/ : DB에 저장된 4번째 자리 숫자(INT) 그대로 반환"""
    with connection.cursor() as cursor:
        cursor.execute("""
            SELECT o.employee_id, e.name, o.online_ip, o.login_time 
            FROM online_ip o
            JOIN employees e ON o.employee_id = e.employee_number
            ORDER BY o.login_time DESC
        """)
        rows = cursor.fetchall()

    result = [{
        'id': r[0],
        'emp_name': r[1],
        'ip': r[2],  # 4번째 자리 정수(INT) 그대로 전달
        'login_time': r[3].strftime('%Y-%m-%d %H:%M:%S') if hasattr(r[3], 'strftime') else str(r[3])
    } for r in rows]
    return JsonResponse(result, safe=False)


@csrf_exempt
def dashboard_threats(request):
    with connection.cursor() as cursor:
        cursor.execute("""
            SELECT l.employee_id, e.name, l.no_access_domain, l.access_time 
            FROM no_access_addr_log l
            LEFT JOIN employees e ON l.employee_id = e.employee_number
            ORDER BY l.access_time DESC
            LIMIT 50
        """)
        rows = cursor.fetchall()

    result = [{
        'id': f"{r[0]}_{idx}",
        'violator': r[1] if r[1] else f"사번 {r[0]}",
        'blocked_domain': r[2],
        'time': r[3].strftime('%Y-%m-%d %H:%M:%S') if hasattr(r[3], 'strftime') else str(r[3])
    } for idx, r in enumerate(rows)]
    return JsonResponse(result, safe=False)


@csrf_exempt
def api_security_logs(request):
    """GET /api/security/logs : 출발지 IP(src)도 DB의 4번째 자리 숫자 그대로 반환"""
    with connection.cursor() as cursor:
        cursor.execute("""
            SELECT l.employee_id, e.name, o.online_ip, l.no_access_domain, l.access_time
            FROM no_access_addr_log l
            LEFT JOIN employees e ON l.employee_id = e.employee_number
            LEFT JOIN online_ip o ON l.employee_id = o.employee_id
            ORDER BY l.access_time DESC
            LIMIT 30
        """)
        rows = cursor.fetchall()

    result = []
    for idx, r in enumerate(rows, start=1):
        t_str = r[4].strftime('%H:%M:%S') if hasattr(r[4], 'strftime') else str(r[4])[-8:]
        emp_name = r[1] if r[1] else f"사번 {r[0]}"
        src_ip = r[2] if r[2] is not None else 0  # 숫자 그대로 전달
        result.append({
            'id': idx,
            'time': t_str,
            'src': src_ip,
            'dest': r[3],
            'protocol': 'HTTP/TCP',
            'info': f"차단 도메인 접근 시도 탐지 ({emp_name})"
        })

    if not result:
        result = [
            {'id': 1, 'time': '12:05:28', 'src': 11, 'dest': 5, 'protocol': 'TCP', 'info': 'SYN Flooding 의심'},
            {'id': 2, 'time': '12:05:25', 'src': 10, 'dest': 8, 'protocol': 'UDP', 'info': 'DNS Query (google.com)'}
        ]
    return JsonResponse(result, safe=False)


@csrf_exempt
def api_admin_assets(request):
    """GET /api/admin/assets : 할당 IP도 DB의 4번째 자리 숫자 그대로 반환"""
    with connection.cursor() as cursor:
        cursor.execute("""
            SELECT e.employee_number, e.name, e.is_manager, o.online_ip
            FROM employees e
            LEFT JOIN online_ip o ON e.employee_number = o.employee_id
            WHERE e.deleted_at IS NULL
            ORDER BY o.online_ip DESC, e.employee_number ASC
            LIMIT 50
        """)
        rows = cursor.fetchall()

    assets = []
    for idx, r in enumerate(rows, start=1):
        emp_num, name, is_mgr, active_ip = r
        ip_addr = active_ip if active_ip is not None else 0  # 숫자 그대로 전달
        status = '사용중' if active_ip is not None else '대기(오프라인)'
        dept = '보안1팀' if is_mgr else '보안관제팀'
        assets.append({
            'asset_id': idx,
            'ip_address': ip_addr,
            'device_name': f"PC-SEC-{emp_num:03d}",
            'owner_name': name,
            'department': dept,
            'status': status
        })
    return JsonResponse(assets, safe=False)


# =========================================================
# PART 5. 그룹웨어 위젯/전자결재/게시판/공지사항 API
# =========================================================

NOTICES_MEMORY = [
    {'id': 1, 'post_id': 1, 'category': '공지', 'title': '[필독] 사내 보안 관제 시스템 오픈 안내', 'author': '관리자', 'author_name': '관리자', 'date': '2026-09-29', 'views': 152},
    {'id': 2, 'post_id': 2, 'category': '공지', 'title': '10월 전사 휴무일 및 연차 사용 안내', 'author': '인사팀', 'author_name': '인사팀', 'date': '2026-09-25', 'views': 304}
]

POSTS_MEMORY = [
    {'post_id': 105, 'category': '일반', 'title': '이번 달 회식 장소 추천받습니다.', 'author_name': '이영업', 'date': '2026-09-29', 'views': 42},
    {'post_id': 104, 'category': '일반', 'title': 'VSCode 새로운 확장프로그램 공유해요', 'author_name': '최프론트', 'date': '2026-09-28', 'views': 128},
    {'post_id': 103, 'category': '일반', 'title': '구내식당 메뉴 건의드립니다.', 'author_name': '김철수', 'date': '2026-09-27', 'views': 85}
]

APPROVALS_MEMORY = [
    {'id': 101, 'doc_id': 101, 'title': '서버 증설 요청건', 'type': '기안서', 'status': '대기', 'date': '2026-09-29'},
    {'id': 98, 'doc_id': 98, 'title': '추석 연휴 연차 신청', 'type': '휴가신청서', 'status': '승인', 'date': '2026-09-15'}
]


@csrf_exempt
def api_dashboard_summary(request):
    return JsonResponse({
        'recentNotices': NOTICES_MEMORY,
        'pendingApprovals': [{'id': d['doc_id'], 'title': d['title'], 'status': '결재 대기'} for d in APPROVALS_MEMORY if d['status'] == '대기']
    })


@csrf_exempt
def api_approvals_my(request):
    if request.method == 'POST':
        data = parse_body(request)
        new_id = max([d['doc_id'] for d in APPROVALS_MEMORY], default=100) + 1
        new_doc = {
            'id': new_id,
            'doc_id': new_id,
            'title': data.get('title', '신규 기안 문서'),
            'type': data.get('type', '기안서'),
            'status': '대기',
            'date': date.today().strftime('%Y-%m-%d')
        }
        APPROVALS_MEMORY.insert(0, new_doc)
        return JsonResponse(new_doc, status=201)
    return JsonResponse(APPROVALS_MEMORY, safe=False)


@csrf_exempt
def api_posts(request):
    category = request.GET.get('category', '일반')
    if request.method == 'POST':
        data = parse_body(request)
        cat = data.get('category', category)
        if cat == '공지':
            new_id = max([n['post_id'] for n in NOTICES_MEMORY], default=0) + 1
            item = {
                'id': new_id, 'post_id': new_id, 'category': '공지',
                'title': data.get('title', '공지사항'), 'author': data.get('author', '관리자'),
                'author_name': data.get('author', '관리자'), 'date': date.today().strftime('%Y-%m-%d'), 'views': 1
            }
            NOTICES_MEMORY.insert(0, item)
        else:
            new_id = max([p['post_id'] for p in POSTS_MEMORY], default=100) + 1
            item = {
                'post_id': new_id, 'category': '일반',
                'title': data.get('title', '게시글'), 'author_name': data.get('author_name', '익명'),
                'date': date.today().strftime('%Y-%m-%d'), 'views': 1
            }
            POSTS_MEMORY.insert(0, item)
        return JsonResponse(item, status=201)

    if category == '공지':
        return JsonResponse(NOTICES_MEMORY, safe=False)
    return JsonResponse(POSTS_MEMORY, safe=False)
