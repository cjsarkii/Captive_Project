/**
 * @file hash_table.h
 * @brief 방화벽 도메인 탐색을 위한 해시 테이블 및 Mutex 락 제어 모듈
 * @author 최재섭 (cjsarkii)
 * @date 2026-11-15
 * @details
 * 해시테이블의 체이닝 기법을 적용하여 O(1) 속도의 초고속 도메인 탐색을
 * 지원합니다. 멀티스레드 환경에서의 안전한 접근을 위해 pthread_mutex를
 * 적용합니다. Python 백엔드(Flask)와의 UDS 통신 결과를 메모리에 실시간으로
 * 반영합니다.
 */

#ifndef HASH_TABLE_H
#define HASH_TABLE_H

#include "common.h"

/**
 * @brief 도메인 정보를 담는 단일 해시 노드 구조체
 */
typedef struct HashNode {
  char domain[256];    /**< 차단 또는 허용할 대상 도메인 문자열 */
  uint8_t status_code; /**< 도메인의 정책 상태 코드 (예: LOG_AI_BLOCK) */
  double ai_score;     /**< AI 모델이 판별한 악성 의심 점수 (-1.0은 관리자 수동
                          등록) */
  struct HashNode
      *next; /**< 해시 충돌(Collision) 해결을 위한 체이닝(Chaining) 포인터 */
} HashNode;

/**
 * @brief 도메인 관리용 메인 해시 테이블 구조체
 */
typedef struct {
  HashNode *buckets[HASH_TABLE_SIZE]; /**< 해시 노드들을 담는 버킷 배열 */
  pthread_mutex_t
      hash_lock; /**< 테이블 Read/Write 시 동시 접근을 막는 뮤텍스 락 */
} HashTable;

/**
 * @name 전역 해시 테이블 인스턴스
 * @details AI가 의심(Doubt)으로 판단한 도메인은 설정된 임계치 기준과 판정결과를
 * 비교하여 더 가까운 성격의 해시테이블에 분산 저장됩니다.
 * 예컨대 임계치 기준이 허용: 30점, 차단: 70점이라면 35점을 받은 의심도메인은
 * whitelist_table에 저장됩니다.
 * 또한 의심도메인에 대한 정확한 판별 상태(수동 차단, AI 100% 차단, AI 의심
 * 등)는 해시 노드 내부의 `status_code`를 통해 명확히 구분합니다.
 */
///@{
extern HashTable whitelist_table; /**< 허용 도메인 관리 테이블 (AI 의심-통과 도메인 포함) */
extern HashTable blacklist_table; /**< 차단 도메인 관리 테이블 (AI 의심-차단 도메인 포함) */
///@}

/**
 * @brief 해시 테이블의 뮤텍스 락을 초기화합니다.
 */
void init_hash_table(void);

/**
 * @brief 문자열 도메인을 기반으로 해시 인덱스를 고속 연산합니다. (djb2 알고리즘
 * 기반)
 * @param domain 해시값을 추출할 도메인 문자열
 * @return 연산된 해시 배열 인덱스 (0 ~ HASH_TABLE_SIZE-1)
 */
unsigned int hash_function(const char *domain);

/**
 * @brief 해시 테이블에 새로운 도메인 정책을 추가하거나 기존 값을 갱신합니다.
 * @param table 대상 해시 테이블 포인터
 * @param domain 추가/갱신할 도메인 문자열
 * @param status_code 도메인의 정책 상태 코드
 * @param ai_score AI 악성 의심 점수
 */
void insert_domain(HashTable *table, const char *domain, uint8_t status_code,
                   double ai_score);

/**
 * @brief 해시 테이블에서 도메인의 존재 여부를 검색하고 상태 값을 반환합니다.
 * @param table 대상 해시 테이블 포인터
 * @param domain 검색할 도메인 문자열
 * @param status_code [out] 찾은 도메인의 상태 코드를 담을 포인터 (NULL 허용)
 * @param ai_score [out] 찾은 도메인의 AI 점수를 담을 포인터 (NULL 허용)
 * @return 도메인 존재 여부 (FIND_DOMAIN 또는 EMPTY_DOMAIN)
 */
int search_domain(HashTable *table, const char *domain, uint8_t *status_code,
                  double *ai_score);

/**
 * @brief 해시 테이블에서 특정 도메인을 완전히 삭제합니다.
 * @param table 대상 해시 테이블 포인터
 * @param domain 삭제할 도메인 문자열
 */
void delete_domain(HashTable *table, const char *domain);

/**
 * @brief 락을 파괴하지 않고 해시 테이블 내부의 모든 노드 메모리만 비웁니다.
 * @param table 대상 해시 테이블 포인터
 */
void clear_hash_table(HashTable *table);

/**
 * @brief 해시 테이블의 모든 노드를 비우고 뮤텍스 락까지 파괴하여 자원을 완전히
 * 반환합니다.
 * @param table 대상 해시 테이블 포인터
 */
void free_hash_table(HashTable *table);

#endif // HASH_TABLE_H