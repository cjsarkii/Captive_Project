# SecureTech — Out-of-Band 캡티브 포털 사내망 접근제어 및 보안 관제 시스템

L3 스위치 포트 미러링(SPAN) 기반의 **Out-of-Band 사내망 접근제어(NAC) 및 보안 관제 시스템**입니다.  
사내망 트래픽을 인라인(Inline) 장비로 통과시키지 않고 미러링으로 수집·분석하여, 비인가 단말 및 악성 도메인 접근 시에만 Raw 패킷(HTTP 302 Redirect / TCP RST)을 인젝션해 세션을 제어합니다.

> **본 저장소의 범위:** 4인 팀 프로젝트(2026.09.28 ~ 2026.11.13, 8주) 중 본인이 직접 설계·구현·고도화한 **C 패킷 엔진, Flask 비동기 미들웨어, Django 브리지(WSGI), AI 연동 파이프라인, 위협 로그 API/경보 연동 및 DB 스키마**를 중심으로 정리했습니다.

---

## 1. 아키텍처 채택 배경 및 통제 범위

### Out-of-Band 방식을 선택한 이유
- **단일 장애점(SPOF) 회피:** 인라인 프록시 장애 시 사내 인터넷 전체가 마비되는 위험을 차단하고, 정상 트래픽은 무지연으로 통과시킵니다.
- **선별적 세션 개입:** 미인증 단말, MAC 스푸핑, 블랙리스트/AI 차단·미분류 도메인 접근 시에만 별도 송신 인터페이스(`eno4`)로 패킷을 인젝션합니다.

### Out-of-Band 기준 통제 구분
| 구분 | 대상 이벤트 | 처리 방식 | 기록 테이블 |
| :--- | :--- | :--- | :--- |
| **세션 차단 (`BLOCKED`)** | 미인증 HTTP 접근, MAC 스푸핑, 블랙리스트/AI 차단·의심 도메인 | HTTP 302 리다이렉트(`/`, `/ban`, `/blocked`, `/doubt`) + 서버 측 TCP RST 인젝션 | `web_access_log`, `unauth_threat_log`, `online_ip_mac_mismatch_log` |
| **위협 탐지 (`DETECTED`)** | 외부 DNS 서버의 `NXDOMAIN` 응답(DGA 의심) | UDP 53 미러링 파싱, 미인증 단말 목적지 MAC(`ether_dhost`) 추출 및 2초 디바운싱 | 인증: `web_access_log`<br>미인증: `unauth_threat_log` |

---

## 2. 인프라 및 네트워크 구성

<!-- draw.io 물리 토폴로지 이미지 추가 -->
<!-- ![Physical Network Topology](docs/images/00_network_topology.png) -->

| 장비 / 서버 | OS / 스펙 | 인터페이스 & IP | 역할 |
| :--- | :--- | :--- | :--- |
| **L3 Switch** | Cisco Catalyst 3750G | `Gi1/0/7~22` → `Gi1/0/2` (SPAN) | VLAN 망 분리 및 사내 단말망(`192.168.2.0/24`) 양방향 트래픽 미러링 |
| **PCAP Server** | Rocky Linux 8.10 (HP DL360 Gen9) | `eno1`: `192.168.1.17` (관리)<br>`eno2`: 미러링 RX<br>`eno3`: `192.168.3.243` (백엔드)<br>`eno4`: 인젝션 TX | C `libpcap` 패킷 엔진, Flask 미들웨어(`:80`), AI 워커(`ai_tool.py`) |
| **Web + Backend** | Rocky Linux 8.10 (HP DL360 Gen9) | `eno1`: `192.168.1.23` (관리)<br>`eno2`: `192.168.4.100` (DB망)<br>`eno3`: `192.168.3.23` (PCAP망) | Django 브리지(`:8080`), 관리자 WAS(Nginx `:80` → DRF `:8000`), 경보 데몬 |
| **DB Server** | Rocky Linux 8.10 (HP DL360 Gen9) | `eno1`: `192.168.1.15` (관리)<br>`eno4`: `192.168.4.15` (격리 DB망) | MariaDB 10.3.39 (`internal_db`) |

---

## 3. 소프트웨어 아키텍처 (3-Tier)

![3-Tier Software Architecture](docs/images/01_sw_architecture_3tier.png)

- **Layer 1 — C Packet Engine (`libpcap`, POSIX Threads):** `eno2`(32MB)로 패킷을 수집해 `PacketRingBuffer`(10,000 슬롯)에 적재하고, 8개 워커 스레드가 `djb2` 해시 테이블(20,000 버킷)과 IP/MAC 세션을 검증한 뒤 `eno4`(32MB)로 302/RST를 인젝션합니다.
- **Layer 2 — Flask Middleware (`pcap_backend.py`, Waitress `:80` · 64 Threads):** 캡티브 포털 인증 화면을 서빙하며, `asyncio` UDS 서버로 C 엔진의 로그·토큰을 병렬 수신하고 3계층 상태 동기화를 조율합니다.
- **Layer 3 — Django Bridge (`backend_bridge.py`, Waitress `:8080` · 64 Threads) & MariaDB:** IP 화이트리스트(`ALLOWED_IPS`) 기반 내부 API를 제공하며, 배치 적재(`executemany`)와 트랜잭션 원자성(`transaction.atomic`)을 보장합니다.

---

## 4. 기술 스택

| 영역 | 기술 | 적용 내용 |
| :--- | :--- | :--- |
| **Backend / WSGI** | Python 3.9, Django 4.1.13, DRF, Flask, Waitress, Asyncio | 원시 소켓 브리지 WSGI 전환(`:8080`), 비동기 UDS 서버, 위협 로그 전용 조회/CSV API |
| **Database** | MariaDB 10.3.39, Raw SQL (`executemany`), Django ORM | 50ms 배치 `INSERT IGNORE`, `transaction.atomic()` 이중 적재, `unauth_threat_log` 분리 |
| **Systems / Low-Level** | C (GCC 8.5.0), `libpcap` 1.9.1, `pthread`, UDS | 10,000 슬롯 링 버퍼, 8 워커, `__thread` 영구 UDS, 수동 IP/TCP 체크섬, DNS `NXDOMAIN` 파싱 |
| **AI / Verification** | Scikit-learn 1.6.1 (`TF-IDF` + `RandomForest`), Wireshark, `tcpdump` | 비동기 AI 추론 데몬(15건 청크·3회 재시도), 50스레드 멀티스레드 부하 테스트 스크립트 |

---

## 5. 핵심 구현 및 트러블슈팅

### 5-1. 3계층 프로세스 기동 순서 독립 동기화 및 상태 정합성 확보
![3-Tier Process Sync](docs/images/02_seq_3tier_sync.png)
- **문제:** C 엔진·Flask·Django 기동 순서에 따라 빈 정책 상태로 패킷이 처리되거나, 단일 프로세스 재기동 시 삭제된 도메인·만료 세션이 C 메모리에 잔류(Ghost Data).
- **해결:**
  - C 엔진 기동 시 `sync_runner.py`로 `SYNC_DONE` 수신까지 블로킹(`recv()`, CPU 0%) 대기 후 `pcap_loop()` 진입.
  - Flask 재기동 시 `is_c_server_alive()` 실제 `connect()` 프로빙으로 좀비 소켓 배제, Django 재기동 시 `/api/django_boot` 훅 호출.
  - `sync_lock` + 5초 쿨다운 락으로 중복 동기화를 차단하고 `POLICY` → `CLEAR_IPS` → `RESTORE` → `CLEAR_ALL` → 도메인 스트리밍 순서 강제.
  - `SIGINT` 수신 시 워커 `pthread_join()`, 해시 메모리 해제, 6개 UDS 파일 `unlink()`로 안전 종료 보장.

### 5-2. 대량 트래픽 I/O 병목 해소 및 SSOT 배치 파이프라인 전환
![SSOT Batch Pipeline](docs/images/03_seq_ssot_batch_pipeline.png)
- **문제:** 건별 UDS 연결/해제, TCP/UDS 스트림 단편화, 원시 소켓 브리지 한계, 건별 DB `INSERT`, AI 병렬 전송으로 인한 DB–C 메모리 불일치.
- **해결:**
  - 워커별 스레드 로컬 영구 UDS(`__thread int`) 적용 및 `domain_sync_thread`의 `leftover[8192]` 개행(`\n`) 기준 스트림 재조립.
  - 브리지·미들웨어를 Waitress WSGI(각 64스레드)로 전환하고, 로그 플러시(0.5초, 20스레드 풀) 및 도메인 갱신(50ms 배치)을 비동기화.
  - AI 판별 흐름을 **AI(`ai_tool.py`, 15건 청크·3회 재시도) → Django(`executemany` DB 선적재) → Flask(`/api/batch_update`) → C 엔진**의 단일 진실 공급원(SSOT) 구조로 일원화.

### 5-3. 미인증 위협 로그(DGA·MAC 스푸핑) 분리 및 원자적 적재·경보 연동
![Threat Log Separation & Atomic Insert](docs/images/04_seq_threat_log_atomic.png)
- **문제:** `web_access_log`의 세션 FK 제약으로 미인증 단말 위협 적재 불가, MAC 스푸핑 적재 경로 분리 시 경보 데몬(`watch_mac_alerts.py`) 누락, DNS 재전송으로 인한 중복 로그 폭증.
- **해결:**
  - C 엔진에서 UDP 53 `RCODE=3`(NXDOMAIN)을 탐지하고, 미인증 단말(`is_active == 0`)에 한해 `ether_dhost` MAC을 추출.
  - Flask에서 2초 디바운싱(`dga_debounce_cache`) 적용 후 외래키 제약 없는 `unauth_threat_log`로 분리 라우팅.
  - `POST /api/unauth_threat_log` 내부에 `transaction.atomic()`을 적용해 `MAC_SPOOFING` 이벤트 발생 시 `unauth_threat_log`와 `online_ip_mac_mismatch_log`를 동시 적재하여 이중 탭 UI(`get_unauth_threat_logs`) 및 Slack/Discord 경보(10초 폴링, 10분 쿨다운) 정합성 확보.

### 5-4. Out-of-Band 패킷 인젝션 1회용 토큰 경합 해소 및 세션 무결성
- **문제:** 302 리다이렉트 후 브라우저 요청이 UDS 토큰 등록보다 먼저 도착해 간헐적 `403 Forbidden` 발생.
- **해결:** `consume_token_strict()`에서 50ms 간격 최대 20회(1초) 대기 후 확인 즉시 파기하여 1회용성과 도착 순서 역전을 동시 해결하고, `@app.after_request`로 `Cache-Control: no-store` 강제. 인증 시 `transaction.atomic()`으로 중복 로그인 기존 세션을 교체하고 C 엔진에 `DEL` → `AUTH` 순차 전달.

---

## 6. 핵심 데이터베이스 테이블 (본인 설계·연동 중심)

- `online_list`: 현재 활성 인증 세션 (`UNIQUE(online_ip)`로 단일 IP 다중 세션 차단)
- `online_list_log`: 사원 접속 이력(감사 및 로그 FK 기준)
- `web_access_log`: 인증 단말 웹 접근 및 DGA 의심 로그 (`online_list_log_id` FK)
- `unauth_threat_log`: 미인증 단말 DGA 및 MAC 스푸핑 전용 위협 테이블 (`idx_detected_at`, `idx_threat_type`)
- `online_ip_mac_mismatch_log`: MAC 스푸핑 경보(`watch_mac_alerts.py`) 및 사원 보안 점수 연계 테이블
- `fixed_whitelist_addr` / `fixed_blacklist_addr` & `whitelist_addr` / `blacklist_addr`: 학습·고정 정책과 수동/AI 동적 정책 분리 (`UNION` 동기화)
- `eqp_run_time` / `ai_threshold_config`: 근무시간·세션 만료 주기 및 AI 판별 임계치 실시간 정책 테이블

---

## 7. 검증 및 테스트

- **멀티스레드 부하 테스트 (`realsite_injectPacket.py`):** 9.5만 도메인 풀 샘플링(`GENERATE`/`REUSE`) 및 DB 라이브 도메인 전수(`DB_LIVE`) 모드, 동시 스레드 50개 환경에서 1,500건 집중 요청 시 C 엔진 라우팅(`/blocked`, `/analyzing`, `/doubt`, `Pass`, `RST`)과 DB 적재 정합성 검증 완료.
- **실전 MAC 스푸핑 검증:** 테스트 단말(`192.168.2.30`) 위조 MAC 주입 시 `/ban` 302 + TCP RST 차단, `unauth_threat_log`·`online_ip_mac_mismatch_log` 동시 적재, Slack 관제 채널 경보 수신 확인.
- **패킷 레벨 검증:** Wireshark를 통해 302 Found 응답 패킷의 IP/TCP 체크섬·Seq/Ack 정합성 및 서버 측 TCP RST 주입 확인.

---

## 8. 디렉토리 구조

```text
Captive_Project/
├── pcap-engine/
│   ├── c-engine/
│   │   ├── include/          # common.h, packet_core.h, hash_table.h, auth_session.h, inject_action.h, ipc_uds.h
│   │   ├── src/              # main.c, packet_core.c, hash_table.c, auth_session.c, inject_action.c, ipc_uds.c
│   │   └── Makefile
│   ├── flask-middleware/     # pcap_backend.py, sync_runner.py, templates/
│   └── ai-model/             # train_model.py, ai_tool.py
├── web-server/
│   ├── django-bridge/        # backend_bridge.py (Waitress :8080)
│   └── securetech-was/       # Django DRF API (models.py, log_views.py, watch_mac_alerts.py)
├── db/
│   └── schema.sql            # MariaDB 10.3.39 DDL
└── tests/
    └── realsite_injectPacket.py