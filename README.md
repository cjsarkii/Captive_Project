# SecureTech — Out-of-Band방식의 사내망 네트워크 구성과 보안 관제 시스템 구축

Cisco L3 스위치 포트 미러링(SPAN) 기반의 **Out-of-Band 캡티브 포털 접근제어 및 보안 관제 시스템**입니다.  
사내망 트래픽을 인라인(Inline)으로 통과시키지 않고 미러링으로 복제·분석하여, 비인가 단말이나 유해 사이트 접근이 감지될 때만 별도 송신 포트로 안내·차단 패킷을 발송합니다.

> **문서 목적:** 본 `README.md`는 시스템의 작동 방식, 계층별 데이터 처리 흐름, 코드 구조 및 빌드·실행·테스트 방법을 정리한 기술 매뉴얼입니다.

---

## 1. 시스템 구성 및 네트워크 토폴로지

물리 L3 스위치 1대와 Rocky Linux 8.10 서버 3대(각 4-NIC)로 네트워크 대역을 분리해 운영합니다. 패킷 탐지 서버는 **미러링 수신(`eno2`)과 차단 패킷 송신(`eno4`) 포트를 물리적으로 분리**해 정상 트래픽 지연과 패킷 루프를 방지합니다.


![Physical Network Topology](docs/images/00_network_topology.png)

### 1-1. 서버 및 네트워크 배치

| 장비 / 서버 | 환경 / 사양 | 네트워크 인터페이스 및 IP | 구동 프로세스 / 역할 |
| :--- | :--- | :--- | :--- |
| **L3 Switch** | Cisco Catalyst 3750G | `Gi1/0/7~22` → `Gi1/0/2` (SPAN) | VLAN 망 분리, 사내 단말망(`192.168.2.0/24`) 양방향 트래픽 미러링 |
| **PCAP Server** | Rocky Linux 8.10<br>(HP DL360 Gen9, 4-NIC) | `eno1`: `192.168.1.17` (관리망)<br>`eno2`: 미러링 수신 전용 (32MB)<br>`eno3`: `192.168.3.243` (내부 중계망)<br>`eno4`: 패킷 송신 전용 (32MB) | C 패킷 탐지 엔진, Flask 미들웨어(`:80`), AI 판별 워커 |
| **Web + Backend** | Rocky Linux 8.10<br>(HP DL360 Gen9, 4-NIC) | `eno1`: `192.168.1.23` (관리망)<br>`eno2`: `192.168.4.100` (DB망)<br>`eno3`: `192.168.3.23` (PCAP망) | Django 중계 서버(`:8080`), 관리자 WAS(Nginx `:80` → Django `:8000`), 경보 감시 데몬 |
| **DB Server** | Rocky Linux 8.10<br>(HP DL360 Gen9, 4-NIC) | `eno1`: `192.168.1.15` (관리망)<br>`eno4`: `192.168.4.15` (DB 격리망) | MariaDB 10.3.39 (`internal_db`) — 단말망·PCAP망 직접 접근 차단 |

### 1-2. 3계층 소프트웨어 구조

![3-Tier Software Architecture](docs/images/01_sw_architecture_3tier.png)

| 계층 | 구성 요소 | 주요 책임 |
| :--- | :--- | :--- |
| **Layer 1** | **C 패킷 탐지 엔진** (`libpcap`, POSIX 스레드) | 미러링 패킷 수집, 세션·도메인 메모리 판별, 차단/안내 패킷 송신, DNS 오류 파싱 |
| **Layer 2** | **Flask 미들웨어** (Waitress `:80`, 64스레드 / Asyncio UDS) | 캡티브 포털 인증·안내 화면 서빙, 1회용 토큰 검증, 3계층 상태 동기화 및 로그 전달 |
| **Layer 3** | **Django 중계 서버** (Waitress `:8080`, 64스레드) & **MariaDB** | 정책·로그 DB 일괄 저장 및 조회, 위협·경보 동시 저장, 관리자 화면·Slack 경보 연동 |

---

## 2. 작동 방식 및 데이터 처리 흐름 (How It Works)

### 2-1. 패킷 수신 · 판별 및 세션 제어 흐름

1. **선별 수집 및 큐잉:** C 엔진은 `eno2`에서 사내망 HTTP 송신(TCP 80, 포털 자체 트래픽 제외)과 외부 DNS 응답(UDP 53)만 커널 필터로 선별 수집해 10,000 슬롯 링 버퍼에 적재합니다.
2. **멀티스레드 분석:** 8개의 워커 스레드가 버퍼에서 패킷을 꺼내 메모리의 활성 세션(IP-MAC 매핑)과 도메인 해시 테이블(허용·차단 각 20,000 버킷)을 조회합니다.
3. **조건별 처리:**

| 감지 상황 | 판단 기준 | 처리 동작 |
| :--- | :--- | :--- |
| **미인증 단말 HTTP 접근** | 활성 세션 목록에 없는 IP | `eno4`로 1회용 토큰이 포함된 인증 페이지 리다이렉트(HTTP 302) + 서버 측 TCP RST 발송 |
| **MAC 스푸핑 (기기 위장)** | 인증된 IP이지만 등록된 MAC 주소와 불일치 | `eno4`로 차단 안내(`/ban`) 302 + TCP RST 발송 후 위협 이벤트 전송 (`세션 차단`) |
| **차단 / AI 위험·의심 도메인** | 차단 해시 또는 AI 의심 정책 일치 | `eno4`로 차단·주의 안내(`/blocked`, `/doubt`) 302 + TCP RST 발송 |
| **미분류(신규) 도메인** | 허용·차단 목록 모두에 없음 | 분석 대기 안내(`/analyzing`) 302 발송 및 AI 판별 워커로 도메인 전달 |
| **존재하지 않는 도메인 (DGA 의심)** | 외부 DNS 응답이 `NXDOMAIN` 오류 | 패킷 파싱 후 로그 전송 (`위협 탐지`). 미인증 단말은 응답 패킷의 목적지 MAC을 직접 추출 |

4. **인증 및 1회용 토큰 검증:**
   * 브라우저가 리다이렉트 화면에 접속하면 Flask 미들웨어가 1회용 토큰을 검증합니다. 브라우저 요청이 내부 토큰 등록보다 먼저 도착할 경우 50ms 간격으로 최대 1초(20회) 대기한 뒤 검증 즉시 토큰을 폐기하며, 응답 캐시를 비활성화(`Cache-Control: no-store`)합니다.
   * 사원 인증이 완료되면 엔진 캐시에서 단말의 실제 MAC 주소를 확인해 DB 세션을 갱신(중복 로그인 시 기존 세션 교체)하고, 기존 IP 해제 → 신규 IP 승인 순으로 엔진 메모리에 반영합니다.
   * 근무시간 외 유휴 상태가 설정 주기를 초과한 단말은 엔진 타이머가 자동으로 세션을 만료시킵니다.

---

### 2-2. 단방향 정책 · AI 판별 데이터 파이프라인

![Unidirectional Batch Pipeline](docs/images/03_seq_ssot_batch_pipeline.png)

모든 도메인 정책은 **DB를 유일한 기준**으로 삼아 **`DB 선적재 → 중계 서버 → 미들웨어 → 탐지 엔진`** 단방향으로만 전파됩니다.

1. **AI 추론:** AI 워커(`ai_tool.py`, `TF-IDF` + `RandomForest`)가 C 엔진에서 전달받은 미분류 도메인의 위험도를 평가합니다(5초 중복 평가 방지). 결과는 15건 단위로 묶어 최대 3회 재시도하며 Django 중계 서버(`:8080`)로 전송합니다.
2. **DB 일괄 선적재:** Django 중계 서버는 요청을 메모리에 버퍼링한 뒤 즉시 응답을 반환하고, 백그라운드 워커가 **50ms 주기**로 모아 MariaDB에 일괄 저장합니다.
3. **엔진 일괄 전파:** DB 저장에 성공한 정책만 Flask 미들웨어로 전달되며, 미들웨어 역시 **50ms 주기**로 묶어 로컬 정책 파일을 갱신하고 단일 유닉스 도메인 소켓(UDS) 연결로 C 엔진에 전송합니다.
4. **스트림 재조립:** C 엔진의 정책 수신 스레드는 8KB 잔여 버퍼를 사용해 줄바꿈(`\n`) 기준으로 잘린 데이터를 재조립한 뒤 메모리 해시 테이블에 반영합니다.

---

### 2-3. 프로세스 기동 및 재기동 동기화 방식

![3-Tier Process Sync](docs/images/02_seq_3tier_sync.png)

C 엔진, Flask 미들웨어, Django 중계 서버 중 **어느 프로세스를 먼저 실행하거나 단독 재기동해도 최신 DB 상태로 자동 복구**되도록 설계되어 있습니다.

* **기동 대기:** C 엔진은 실행 직후 패킷 수집을 시작하지 않고, 동기화 완료 신호를 받을 때까지 블로킹 상태(CPU 점유 0%)로 대기합니다.
* **생존 확인 및 중복 방지:** 미들웨어는 소켓 파일 존재 여부가 아니라 실제 소켓 연결 시도로 C 엔진의 생존 여부를 확인하며, 5초 중복 방지 잠금으로 동시 동기화 충돌을 차단합니다.
* **초기화 후 전체 적재:** 동기화가 시작되면 C 엔진 메모리의 기존 세션·도메인 목록을 먼저 비운 뒤, `근무시간 정책 → 활성 인증 세션 → 고정 풀(허용·차단 각 40,000건) + 동적 정책` 순으로 최신 DB 상태를 일괄 반영합니다.
* **안전 종료:** `SIGINT` 수신 시 워커 스레드 종료 대기, 해시 메모리 해제, 사용하던 UDS 소켓 파일 삭제를 수행해 재기동 충돌을 방지합니다.

---

### 2-4. 로그 분리 저장 및 실시간 경보 흐름

![Threat Log Separation and Atomic Insert](docs/images/04_seq_threat_log_atomic.png)

* **인증 단말 접속 로그 (`web_access_log`):** 로그인된 사원의 웹 허용·차단·AI 의심 및 사내 DGA 이력을 저장합니다. (0.5초 주기 비동기 전송)
* **미인증 위협 로그 (`unauth_threat_log`):** 사원 세션 외래키 제약이 없는 독립 테이블로, 미인증 PC의 DGA 시도(2초 이내 동일 도메인 중복 로그 억제)와 MAC 스푸핑 이벤트를 격리 저장합니다.
* **MAC 스푸핑 동시 저장 및 Slack 경보:** MAC 위조가 감지되면 중계 서버가 하나의 DB 트랜잭션으로 `unauth_threat_log`(관제 화면용)와 `online_ip_mac_mismatch_log`(경보·보안 점수용)에 동시 기록해 중간 오류 시 전체 취소합니다. 경보 감시 데몬(`watch_mac_alerts.py`)은 10초 주기로 신규 기록을 조회해 Slack으로 긴급 경보를 발송하며, 동일 대상에 대해 10분간 중복 알림을 억제합니다.
* **관리자 조회 구분:** 관리자 '로그 분석실'은 `인증 단말 접속 로그` / `사내 위협 탐지 로그` 2개 탭으로 분리 조회되며, Out-of-Band 기준에 따라 DGA는 **`위협 탐지`**, MAC 스푸핑은 **`세션 차단`**으로 표시됩니다(최대 10만 건 CSV 내보내기 지원).

---

## 3. 데이터베이스 구조 (`internal_db`)

전체 스키마 DDL은 [`db/schema.sql`](db/schema.sql)에 정의되어 있습니다.

| 분류 | 테이블명 | 역할 |
| :--- | :--- | :--- |
| **사원 · 세션** | `employees`, `employee_status_codes`, `prospective_members` | 임직원 정보, 계정 상태(정상·휴직·정지·퇴사), 2차 인증(OTP) 키, 가입 신청 관리 |
| | `online_list`, `online_list_log` | 현재 활성 인증 단말(단일 IP 중복 세션 방지) 및 누적 접속 이력 |
| **도메인 정책** | `fixed_whitelist_addr`, `fixed_blacklist_addr` | AI 학습·기본 허용/차단 고정 도메인 풀 (각 40,000건) |
| | `whitelist_addr`, `blacklist_addr` | 관리자 수동 등록 및 AI 신규 판별 도메인 (삭제 이력 보존 포함) |
| **접속 · 위협 로그** | `web_access_log` | 인증 단말의 웹 접속 결과 및 사내 PC DGA 의심 로그 |
| | `unauth_threat_log` | 미인증 단말 DGA 및 MAC 스푸핑 전용 위협 테이블 |
| | `online_ip_mac_mismatch_log` | MAC 스푸핑 경보 감시 및 사원 보안 점수 연계 테이블 |
| **운영 · AI 설정** | `eqp_run_time` | 근무시간(출·퇴근) 및 유휴 세션 만료 주기 정책 |
| | `ai_threshold_config`, `AI_model_metrics` | AI 위험도 판별 임계치 및 모델 버전별 성능 지표 |

---

## 4. 프로젝트 구조 (Repository Structure)

```text
Captive_Project/
├── pcap-engine/                      # [PCAP 서버] 탐지 엔진 · 미들웨어 · AI
│   ├── c-engine/
│   │   ├── include/                  # 모듈별 헤더 파일
│   │   │   ├── common.h              # 공용 구조체 및 설정 상수
│   │   │   ├── packet_core.h         # 패킷 수집, 링 버퍼, 워커 스레드 선언
│   │   │   ├── hash_table.h          # 허용·차단 도메인 체이닝 해시 테이블
│   │   │   ├── auth_session.h        # IP-MAC 활성 세션 관리 및 유휴 만료
│   │   │   ├── inject_action.h       # HTTP 302 / TCP RST 패킷 생성·체크섬·송신
│   │   │   └── ipc_uds.h             # UDS 소켓 통신 및 스트림 재조립
│   │   ├── src/                      # 각 헤더에 대응하는 C 구현체 및 main.c
│   │   └── Makefile                  # C 패킷 엔진 빌드 스크립트
│   ├── flask-middleware/
│   │   ├── pcap_backend.py           # 캡티브 포털 웹 서버(Waitress) 및 Asyncio UDS 중계
│   │   ├── sync_runner.py            # C 엔진 기동 시 동기화 완료 대기 모듈
│   │   └── templates/                # 인증·차단·분석 대기 안내 HTML 템플릿
│   └── ai-model/
│       ├── train_model.py            # TF-IDF + RandomForest 도메인 분류 모델 학습
│       └── ai_tool.py                # 백그라운드 미분류 도메인 추론 데몬
├── web-server/                       # [Web + Backend 서버] 중계 · 관리자 WAS · 경보
│   ├── django-bridge/
│   │   └── backend_bridge.py         # DB 일괄 적재·정책 조회 전용 중계 서버 (Waitress :8080)
│   └── securetech-was/               # 관리자 관제 API (models.py, log_views.py, watch_mac_alerts.py)
├── db/
│   └── schema.sql                    # MariaDB 10.3.39 테이블 정의서 (DDL)
├── docs/
│   └── images/                       # 아키텍처 및 시퀀스 다이어그램
└── tests/
    └── realsite_injectPacket.py      # 50스레드 멀티스레드 부하 테스트 스크립트
```

---

## 5. 실행 환경 및 빌드 · 구동 가이드

> **주의:** 실제 패킷 수집·송신 기능은 L3 스위치 포트 미러링과 수신(`eno2`)/송신(`eno4`) 2개 이상의 네트워크 인터페이스가 구성된 리눅스 환경(root 또는 `CAP_NET_RAW`/`CAP_NET_ADMIN` 권한)을 전제로 동작합니다.

### 5-1. 사전 요구사항

* **OS:** Rocky Linux 8.10 (Linux 커널 환경)
* **컴파일러 및 C 라이브러리:** GCC 8.5+, `libpcap` 1.9+ (`libpcap-devel`), POSIX Threads (`pthread`)
* **Python 환경:** Python 3.9+ (`Flask`, `Django 4.1.13`, `djangorestframework`, `waitress`, `scikit-learn 1.6.1`, MariaDB 드라이버 등)
* **DB 및 웹 서버:** MariaDB 10.3.39, Nginx

### 5-2. 데이터베이스 초기화 (DB 서버)

```bash
# DB 생성 및 스키마 적용
mysql -u <DB_USER> -p -e "CREATE DATABASE IF NOT EXISTS internal_db DEFAULT CHARACTER SET utf8mb4;"
mysql -u <DB_USER> -p internal_db < db/schema.sql
```

* 초기 운영 시 고정 허용/차단 도메인 데이터(`fixed_whitelist_addr`, `fixed_blacklist_addr`)와 기본 운영 정책(`eqp_run_time`, `ai_threshold_config`)을 적재합니다.

### 5-3. C 패킷 엔진 빌드 (PCAP 서버)

```bash
cd pcap-engine/c-engine
make clean && make run
```

* 환경에 따라 수신/송신 NIC 이름(`eno2`, `eno4`) 및 내부 통신 IP는 `include/main.c` 설정을 확인한 뒤 빌드합니다.

### 5-4. 계층별 프로세스 구동

3계층 프로세스는 **실행 순서에 관계없이 자동 동기화**됩니다. 각 서버의 역할에 맞게 구동합니다.

1. **Web + Backend 서버 (`192.168.3.23`)**
   * Django 중계 서버(`web-server/django-bridge/backend_bridge.py`, 포트 `:8080`) 실행 — 허용 IP 대역(`ALLOWED_IPS`) 확인
   * 관리자 WAS(`web-server/securetech-was`, Nginx `:80` → Django `:8000`) 실행
   * MAC 스푸핑 경보 데몬(`watch_mac_alerts.py`) 실행 (Slack 웹훅 환경 설정 필요)
2. **PCAP 서버 (`192.168.3.243`)**
   * Flask 미들웨어(`pcap-engine/flask-middleware/pcap_backend.py`, 포트 `:80`) 실행
   * AI 판별 데몬(`pcap-engine/ai-model/ai_tool.py`) 실행 *(학습 모델 파일이 없는 경우 `train_model.py` 선행 실행)*
   * 빌드된 C 패킷 엔진 실행 (`sudo` 권한 필요)

---

## 6. 테스트 및 검증 방법

### 6-1. 멀티스레드 부하 테스트
`stressTest/realsite_injectPacket.py`를 사용해 사내 테스트 단말(`192.168.2.0/24` 대역)에서 50개 동시 스레드로 대량 요청을 발생시켜 라우팅(`/blocked`, `/analyzing`, `/doubt`, 정상 통과, RST)과 DB 적재 정합성을 검증할 수 있습니다.

* **지원 테스트 모드:**
  * `GENERATE`: 전체 도메인 풀(약 9.5만 건)에서 표본을 신규 추출해 부하 요청 실행
  * `REUSE`: 이전 실행과 동일한 도메인 표본을 재사용해 AI 판별 → DB 저장 → 엔진 반영 여부 교차 검증
  * `DB_LIVE`: 현재 DB에 등록된 라이브 도메인 전체를 대상으로 정책 일치 여부 검증

### 6-2. 패킷 및 위협 탐지 검증
* **패킷 레벨 확인:** Wireshark 또는 `tcpdump`로 `eno4` 송신 인터페이스를 모니터링해 HTTP 302 응답의 IP/TCP 체크섬, Seq/Ack 값 및 서버 측 TCP RST 주입 여부를 확인합니다.
* **MAC 스푸핑 확인:** 인증된 단말 IP로 위조 MAC 패킷 주입 시 차단 화면 출력, `unauth_threat_log`·`online_ip_mac_mismatch_log` 동시 적재, Slack 경보 수신을 확인합니다.
* **미인증 DGA 확인:** 미인증 단말에서 미존재 도메인 요청 시 `web_access_log`에는 기록되지 않고 `unauth_threat_log`에만 출발 MAC과 함께 격리 저장되는지 확인합니다.

---

## 7. 현재 범위 및 기술적 제한 사항

* **평문 HTTP 및 DNS 중심 제어:** 현재 패킷 파싱 및 302 리다이렉트 개입은 평문 HTTP(TCP 80)와 DNS 응답(UDP 53)을 대상으로 동작합니다. HTTPS(TCP 443) 환경의 도메인 식별은 TLS SNI 파싱 기반 연결 제어로 확장이 필요합니다.
* **Out-of-Band 구조상 DNS 실차단 한계:** 미러링 기반 감시 구조이므로 외부 DNS 응답(DGA 의심)은 탐지 및 관제 기록까지 수행하며, DNS 질의 자체의 선제 차단은 사내 DNS 싱크홀 연동으로 확장할 수 있습니다.
* **장기 운영 로그 저장소:** 50ms 단위 일괄 저장으로 쓰기 병목을 완화했으나, 대규모 장기 로그 검색 시 RDBMS 부하 분산을 위해 기간별 파티셔닝 또는 전용 로그 검색 엔진(Elasticsearch 등) 분리가 권장됩니다.