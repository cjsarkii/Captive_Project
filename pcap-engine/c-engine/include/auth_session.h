/**
 * @file auth_session.h
 * @brief 사내 PC 인증(IP/MAC 바인딩) 및 출퇴근 정책 세션 관리 모듈
 * @author 최재섭 (cjsarkii)
 * @date 2026-11-15
 * @details
 * 사내망에 접속하는 PC의 IP와 MAC 주소 무결성을 검증하고, 관리자가 설정한
 * 타이머 정책(출근/퇴근 시간, 검사 주기)을 기반으로 세션을 만료시킵니다.
 */

#ifndef AUTH_SESSION_H
#define AUTH_SESSION_H

#include "common.h"
#include "packet_core.h" // OriginPacketInfo 구조체 참조

/**
 * @brief 개별 사내 PC의 인증 및 활동 상태를 기록하는 구조체
 */
typedef struct {
  int is_active; /**< 현재 네트워크 인가 상태 (1: 인가, 0: 비인가/만료) */
  uint8_t mac_addr[ETHER_ADDR_LEN]; /**< 백엔드 DB와 동기화된 정상 MAC 주소 */
  uint8_t mac_addr_cache[ETHER_ADDR_LEN]; /**< 패킷에서 방금 추출한 실제 MAC
                                             주소 (캐싱용) */
  time_t last_active_time; /**< 패킷이 감지된 마지막 시간 (세션 연장용) */
  time_t last_log_time; /**< 동일 도메인 중복 로그 방지를 위한 마지막 로그 기록
                           시간 */
  time_t
      last_redir_time; /**< 리다이렉트 무한 루프 방지를 위한 마지막 쏴준 시간 */
  u_int token;         /**< 웹 리다이렉션 인증을 위한 난수 토큰 */
} PcOtp;

/**
 * @brief 전체 C 네트워크 엔진의 정책 및 인증 세션 공유 상태 구조체
 */
typedef struct {
  PcOtp authorized_ip[256]; /**< C 클래스 대역(192.168.2.X) PC들을 관리하기 위한
                               배열 (인덱스가 IP 마지막 옥텟) */
  pthread_mutex_t timer_lock; /**< 세션 데이터 동시 변경을 막는 뮤텍스 락 */
  pthread_cond_t
      interval; /**< 정책 갱신 시 만료 스레드를 강제로 깨우는 조건 변수 */
  pcap_t
      *inject_handle;  /**< 세션 만료 시 즉각적인 RST 인젝션을 위한 pcap 핸들 */
  int start_time;      /**< 관리자가 지정한 인가 시작 시간 (출근 시간) */
  int end_time;        /**< 관리자가 지정한 인가 종료 시간 (퇴근 시간) */
  int expire_interval; /**< 유휴 상태 PC를 만료시키는 주기(초) */
} Authorized_PC;

/**
 * @brief 클라이언트 패킷의 IP와 MAC 주소가 DB에 인가된 정보와 일치하는지
 * 검증합니다.
 * @param origin 분석된 패킷 헤더 구조체
 * @param pc_info 전체 PC 인증 정책 공유 구조체
 * @param ip_end_value 검증할 클라이언트 IP의 마지막 옥텟
 * @return 검증 결과 (INFO_IP_MAC_OK, INFO_IP_MAC_NOT_YET, INFO_MAC_ERR)
 */
int check_ip_and_mac(OriginPacketInfo *origin, Authorized_PC *pc_info,
                     uint8_t ip_end_value);

/**
 * @brief 패킷 내의 HTTP Host 페이로드를 추출하여 차단/허용 여부를 판별합니다.
 * @param origin 분석된 패킷 헤더 구조체
 * @param pc_info 전체 PC 인증 정책 공유 구조체
 * @param packet 원시 패킷 데이터
 */
void check_blacklist_site(OriginPacketInfo *origin, Authorized_PC *pc_info,
                          const u_char *packet, LogData *log_data);

/**
 * @brief 백그라운드에서 동작하며 유휴 PC 세션을 주기적으로 검사하여 자동
 * 만료시킵니다.
 * @param arg 인증 세션(Authorized_PC) 공유 구조체 포인터
 * @return NULL
 */
void *expire_thread(void *arg);

/**
 * @brief 차단/분석 웹페이지로 사용자를 넘길 때 사용할 1회용 난수 토큰을
 * 백엔드로 전송합니다.
 * @param token 생성된 32비트 난수 토큰 값
 */
void send_token(u_int token);

#endif // AUTH_SESSION_H