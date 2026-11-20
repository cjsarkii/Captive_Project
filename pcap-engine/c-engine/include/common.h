/**
 * @file common.h
 * @brief 캡티브 포털 방화벽 프로젝트의 공통 시스템 매크로 및 표준 라이브러리 헤더
 * @author 최재섭 (cjsarkii)
 * @date 2026-11-15
 * @details 
 * 이 헤더는 프로젝트의 모든 소스 파일(.c)에서 가장 먼저 포함되어야 하는 베이스 레이어입니다.
 * 리눅스(glibc) 환경 호환성 매크로, 시스템 공통 상수, 상태 코드 및 IPC 통신용 UDS 소켓 경로를 정의합니다.
 */

#ifndef COMMON_H
#define COMMON_H

/** 
 * @name OS 호환성 매크로
 * @brief 리눅스 환경에서 POSIX 및 BSD 표준 네트워크 구조체를 정상적으로 사용하기 위한 필수 선언입니다.
 */
///@{
#define _DEFAULT_SOURCE
#define __USE_BSD
#define __FAVOR_BSD
#define _GNU_SOURCE
///@}

// 시스템 표준 및 네트워크 라이브러리 일체 (일반 주석 사용)
#include <ctype.h>
#include <net/ethernet.h>
#include <netinet/ether.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <pcap.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/** @name 시스템 공통 상수 */
///@{
#define RING_BUFFER_SIZE 10000 /**< 큐에 담아둘 수 있는 최대 패킷 개수 */
#define MAX_PACKET_SIZE  1600  /**< 이더넷 패킷 최대 크기 (MTU 1514 + 여유분) */
#define HASH_TABLE_SIZE  20000 /**< 도메인 탐색을 위한 해시테이블 버킷 사이즈 */
///@}

/** @name 도메인 및 PC 인증 상태 코드 */
///@{
#define EMPTY_DOMAIN 0         /**< 해시테이블에 입력받은 도메인이 존재하지 않음 */
#define FIND_DOMAIN 1          /**< 해시테이블에 입력받은 도메인이 존재함 */

#define INFO_IP_MAC_OK 1       /**< IP와 MAC 정보가 모두 일치하는 정상 인증 PC */
#define INFO_IP_MAC_NOT_YET 0  /**< IP와 MAC 정보가 아직 없는 미인증 PC */
#define INFO_MAC_ERR -1        /**< IP와 MAC 정보가 불일치하는 MAC 스푸핑 의심 PC */
///@}

/** @name 웹 접근 통제 및 AI 판별 로그 상태 코드 */
///@{
#define LOG_PENDING 0          /**< 라우팅 검사를 시작하기 전 상태코드 기본값 */
#define LOG_MANUAL_BLOCK 1     /**< 관리자 수동 및 고정 블랙리스트 차단 */
#define LOG_MANUAL_PASS 2      /**< 관리자 수동 및 고정 화이트리스트 예외 통과 */
#define LOG_AI_BLOCK 3         /**< AI 모델이 악성으로 판단하여 차단 */
#define LOG_AI_DOUBT_BLOCK 4   /**< AI 의심 - 차단 임계치 초과 */
#define LOG_AI_DOUBT_PASS 5    /**< AI 의심 - 통과 임계치 충족 */
#define LOG_AI_PASS 6          /**< AI 모델이 정상으로 판단하여 통과 */
#define LOG_DGA 7
///@}

/** @name Python(Flask) 백엔드 연동 IPC 통신용 소켓 경로 */
///@{
#define SOCK_PATH           "/tmp/test/authorized_ip"        /**< (RC) 인증된 IP/MAC 정보 조회용 */
#define DOMAIN_SOCK_PATH    "/tmp/test/domain_sync.sock"     /**< (RC) 도메인 갱신 및 실시간 동기화 수신용 */
#define TOKEN_SOCK_PATH     "/tmp/test/token_socket"         /**< (WR) 리다이렉트 웹 토큰 전송용 */
#define EXPIRE_IP_SOCK_PATH "/tmp/test/ip_update_socket"     /**< (WR) PC IP 만료 알림 전송용 */
#define LOG_SOCK_PATH       "/tmp/test/packet_log_socket"    /**< (WR) 패킷 접속 로그 DB 기록 전송용 */
#define AI_SOCKET_PATH      "/tmp/test/ai_eval_socket"       /**< (WR) AI 엔진 실시간 도메인 평가 요청용 */
///@}

/**
 * @brief 스레드 루프 종료 제어 스위치
 * @details SIGINT(Ctrl+C) 수신 시 handle_sigint()에 의해 0으로 변경되며, 모든 스레드가 자원을 안전하게 반환하고 종료되도록 유도합니다.
 */
extern volatile sig_atomic_t keep_running;

#endif // COMMON_H