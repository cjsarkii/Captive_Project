/**
 * @file ipc_uds.h
 * @brief Python(Flask) 백엔드 시스템과의 UNIX Domain Socket(UDS) 통신 전담 모듈
 * @author 최재섭 (cjsarkii)
 * @date 2026-11-15
 * @details
 * C 방화벽 엔진과 웹 백엔드 간의 실시간 정책 동기화, 로그 전송, AI 판별 요청
 * 등을 처리합니다.
 */

#ifndef IPC_UDS_H
#define IPC_UDS_H

#include "common.h"

/**
 * @brief 백엔드로부터 PC 인증 및 정책 갱신(출퇴근 시간 등) 신호를 수신하는 서버
 * 스레드
 * @param arg 인증 세션(Authorized_PC) 갱신을 위한 공유 구조체 포인터
 * @return NULL
 */
void *uds_server_thread(void *arg);

/**
 * @brief 백엔드로부터 실시간 도메인 동기화(블랙/화이트리스트 단건 및 일괄 갱신)
 * 신호를 수신하는 서버 스레드
 * @param args NULL (사용 안함)
 * @return NULL
 */
void *domain_sync_thread(void *args);

/**
 * @brief 만료된 PC 세션의 IP 정보를 백엔드로 전송하여 DB 접속 기록을
 * 업데이트합니다.
 * @param pc_ip 만료 처리된 대상 PC의 IPv4 마지막 옥텟 (예: 192.168.2.X 의 X)
 */
void send_expire_to_backend(int pc_ip);

/**
 * @brief 웹 접근 기록 및 통제 결과(차단/통과) 로그를 비동기 UDS로 백엔드에
 * 쏩니다.
 * @param log_type "LOG_NORMAL", "LOG_BLOCK" 로그 타입 명시자
 * @param client_ip 요청을 시도한 클라이언트 IP 문자열
 * @param target_url 접근을 시도한 목적지 도메인 URL
 * @param status_code AI 또는 관리자 통제 정책 결과 코드
 * @param ai_score AI가 판별한 악성 의심 점수
 */
void send_log_to_backend(const char *log_type, const char *client_ip,
                         const char *target_url, uint8_t status_code,
                         double ai_score, const char *client_mac);

/**
 * @brief IP와 MAC 주소가 불일치하는 스푸핑 의심 상황 발생 시 백엔드에 경고
 * 로그를 쏩니다.
 * @param client_ip 의심되는 클라이언트 IP 문자열
 * @param mac_addr 위조가 의심되는 6바이트 MAC 주소 포인터
 */
void send_mac_err_to_backend(const char *client_ip, const uint8_t *mac_addr);

/**
 * @brief 미탐지된 새로운 도메인 발견 시 AI 분석 데몬으로 평가를 요청합니다.
 * @param domain 평가를 요청할 목적지 도메인 문자열
 * @param client_ip 해당 도메인을 요청한 클라이언트 IP 문자열
 */
void send_domain_to_ai(const char *domain, const char *client_ip);

/**
 * @brief 워커 스레드가 종료될 때 자신이 생성했던 스레드 로컬 UDS 소켓들을 모두
 * 닫습니다.
 */
void close_thread_local_sockets(void);

#endif // IPC_UDS_H