/**
 * @file packet_core.h
 * @brief 패킷 캡처, 환형 큐(Ring Buffer) 관리 및 워커 스레드 할당 모듈
 * @author 최재섭 (cjsarkii)
 * @date 2026-11-15
 * @details
 * libpcap을 이용해 패킷을 수집하고, 생산자-소비자 패턴 기반의 환형 큐를 통해
 * 멀티스레드 워커들에게 패킷 검사 작업을 분배합니다.
 */

#ifndef PACKET_CORE_H
#define PACKET_CORE_H

#include "common.h"
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>

typedef struct {
  char *type;      // "LOG_NORMAL", "LOG_BLOCK", "LOG_DNS_ERROR" 등
  char ip[16];     // 로그를 남길 대상 PC IP
  char url[512];   // 파싱된 도메인
  uint8_t status;  // AI 상태 코드 (LOG_PENDING 등)
  double ai_score; // AI 점수
  char mac[18];
} LogData;

/**
 * @brief 큐에 보관할 단일 패킷 메타정보 및 원시 데이터 구조체
 */
typedef struct {
  struct pcap_pkthdr
      pkthdr; /**< libpcap이 제공하는 패킷 메타정보 (길이, 타임스탬프) */
  u_char packet_data[MAX_PACKET_SIZE]; /**< 실제 패킷 원시 데이터 (깊은 복사하여
                                          보관) */
} PacketNode;

/**
 * @brief 패킷 처리를 위한 멀티스레드 환형 큐 (Ring Buffer) 구조체
 */
typedef struct {
  PacketNode buffer[RING_BUFFER_SIZE]; /**< 패킷을 담아둘 배열 버퍼 */
  int head;             /**< 소비자(워커 스레드)가 빼갈 위치 인덱스 */
  int tail;             /**< 생산자(pcap)가 집어넣을 위치 인덱스 */
  int count;            /**< 현재 큐에 쌓인 패킷의 총 개수 */
  pthread_mutex_t lock; /**< 스레드 동시 접근 방지를 위한 뮤텍스 락 */
  pthread_cond_t cond;  /**< 워커 스레드 Wake-up을 위한 조건 변수 */
} PacketRingBuffer;

/**
 * @brief 원본 패킷의 헤더 계층별 포인터 및 페이로드 정보를 담는 파싱 구조체
 */
typedef struct {
  struct ether_header *e_hdr; /**< 이더넷 헤더 포인터 */
  struct ip *i_hdr;           /**< IP 헤더 포인터 */
  struct tcphdr *t_hdr;       /**< TCP 헤더 포인터 */
  int data_size;              /**< 실제 애플리케이션 데이터(페이로드) 크기 */
  int redir_payload_len;      /**< 리다이렉트 시 주입할 커스텀 페이로드 길이 */
  int inject_flag;            /**< 패킷 인젝션 방향 및 플래그 세팅용 변수 */
  int redir_hdrs_len; /**< 리다이렉트 패킷의 총 헤더 길이 (이더넷+IP+TCP) */
} OriginPacketInfo;

/** @brief 시스템 전역 패킷 대기열 큐 */
extern PacketRingBuffer packet_queue;

/**
 * @brief 패킷의 무결성을 검증하기 위한 IP/TCP 체크섬을 계산합니다.
 * @param ptr 체크섬을 계산할 데이터 버퍼의 시작 포인터
 * @param nbytes 검사할 데이터의 총 바이트 수
 * @return 계산된 16비트 체크섬 값
 */
u_short csum(u_short *ptr, int nbytes);

/**
 * @brief libpcap에서 패킷을 캡처할 때마다 호출되는 콜백 함수 (생산자)
 * @param inject_handle 인젝션을 위해 넘겨받은 pcap 핸들러
 * @param pkthdr 캡처된 패킷의 메타 데이터
 * @param packet 캡처된 패킷의 원시 바이트 배열
 */
void packet_handler(u_char *inject_handle, const struct pcap_pkthdr *pkthdr,
                    const u_char *packet);

/**
 * @brief 큐에서 패킷을 꺼내 분석 및 검증 로직으로 넘기는 워커 스레드 메인 함수
 * (소비자)
 * @param arg 공유 인증 세션(Authorized_PC) 정보 포인터
 * @return NULL (스레드 종료 시)
 */
void *worker_thread(void *arg);

#endif // PACKET_CORE_H