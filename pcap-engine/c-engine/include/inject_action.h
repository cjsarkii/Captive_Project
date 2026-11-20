/**
 * @file inject_action.h
 * @brief 악성 트래픽 차단 및 캡티브 포털 강제 리다이렉션을 위한 패킷 인젝션
 * 모듈
 * @author 최재섭 (cjsarkii)
 * @date 2026-11-15
 * @details
 * 인가되지 않은 PC나 악성 도메인 접근 시, TCP RST 패킷을 위조하여 통신을 즉시
 * 끊거나, HTTP 302 리다이렉트 응답 패킷을 주입(Injection)하여 관리자 안내
 * 페이지로 화면을 전환합니다.
 */

#ifndef INJECT_ACTION_H
#define INJECT_ACTION_H

#include "common.h"
#include "packet_core.h" // OriginPacketInfo 및 csum 사용

/**
 * @brief TCP 체크섬 계산을 위해 필요한 가상(Pseudo) IP 헤더 구조체
 */
typedef struct {
  u_int32_t source_address; /**< 출발지 IP 주소 (Network Byte Order) */
  u_int32_t dest_address;   /**< 목적지 IP 주소 (Network Byte Order) */
  u_int8_t placeholder;     /**< 예약 공간 (항상 0) */
  u_int8_t protocol;        /**< 상위 프로토콜 타입 (항상 IPPROTO_TCP) */
  u_int16_t tcp_length;     /**< TCP 헤더 길이 + 데이터(페이로드) 길이 */
} Pseudo_header;

/**
 * @brief 미인증 PC를 캡티브 포털 인증 로그인 페이지로 강제 리다이렉트 시킵니다.
 * @param inject_handle 인젝션을 수행할 물리 인터페이스 핸들
 * @param origin 원본 요청 패킷의 파싱 정보
 * @param packet 원본 요청 원시 패킷 배열
 * @param token 리다이렉트 URL에 붙여서 보낼 1회용 보안 토큰
 */
void send_redir_to_client(pcap_t *inject_handle, OriginPacketInfo *origin,
                          const u_char *packet, u_int token);

/**
 * @brief 미인증 PC의 웹사이트 접속 및 차단/분석/의심사이트에 대한 접속시도 시
 * 실제 서버로 TCP RST(Reset) 패킷을 위조 전송하여 커넥션을 강제로 파괴합니다.
 * @param inject_handle 인젝션을 수행할 물리 인터페이스 핸들
 * @param origin 원본 요청 패킷의 파싱 정보
 * @param packet 원본 요청 원시 패킷 배열
 */
void send_rst_to_server(pcap_t *inject_handle, OriginPacketInfo *origin,
                        const u_char *packet);

/**
 * @brief 차단(Blacklist) 도메인 접근 시 브라우저를 '사이트 접근 차단 안내'
 * 페이지로 리다이렉트 시킵니다.
 * @param inject_handle 인젝션을 수행할 물리 인터페이스 핸들
 * @param origin 원본 요청 패킷의 파싱 정보
 * @param packet 원본 요청 원시 패킷 배열
 * @param token 보안 토큰
 * @param target_url 차단된 목적지 URL (로그 및 화면 표시용)
 */
void send_blocked_to_client(pcap_t *inject_handle, OriginPacketInfo *origin,
                            const u_char *packet, u_int token,
                            char *target_url);

/**
 * @brief AI가 실시간 평가 중인 신규 도메인 접근 시 '안전도 분석 중' 대기
 * 페이지로 리다이렉트 시킵니다.
 * @param inject_handle 물리 인터페이스 핸들
 * @param origin 원본 패킷 파싱 정보
 * @param packet 원본 패킷 배열
 * @param token 보안 토큰
 * @param target_url 분석 중인 목적지 URL
 */
void send_analyzing_page(pcap_t *inject_handle, OriginPacketInfo *origin,
                         const u_char *packet, u_int token,
                         const char *target_url);

/**
 * @brief IP/MAC불일치가 감지된 PC의 웹사이트 접속을 정지(Ban)페이지로
 * 리다이렉트 시킵니다.
 * @param inject_handle 물리 인터페이스 핸들
 * @param origin 원본 패킷 파싱 정보
 * @param packet 원본 패킷 배열
 * @param token 보안 토큰
 * @param reason 차단 사유 ("MAC_Address_Error")
 */
void send_ban_page(pcap_t *inject_handle, OriginPacketInfo *origin,
                   const u_char *packet, u_int token, const char *reason);

/**
 * @brief AI 평가 결과가 의심(Doubt) 상태인 웹사이트의 접속을 막고
 * 의심(Doubt)페이지로 리다이렉트 시킵니다.
 * @param inject_handle 물리 인터페이스 핸들
 * @param origin 원본 패킷 파싱 정보
 * @param packet 원본 패킷 배열
 * @param token 보안 토큰
 * @param target_url 의심 판정된 목적지 URL
 */
void send_doubt_to_client(pcap_t *inject_handle, OriginPacketInfo *origin,
                          const u_char *packet, u_int token, char *target_url);

#endif // INJECT_ACTION_H