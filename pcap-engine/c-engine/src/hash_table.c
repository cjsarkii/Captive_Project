#include "hash_table.h"

// (참고: 전역 변수로 선언된 배열은 켜질 때 이미 내부가 전부 NULL로 비워져 있음)
HashTable whitelist_table;
HashTable blacklist_table;

// csum과 같은 공식적인 알고리즘 함수(해시테이블 인덱스 도출)
unsigned int hash_function(const char *domain) {
  unsigned long hash = 5381;
  int c;

  while ((c = *domain++))
    // 비트 시프트 연산: hash * 33 + c 와 동일 (CPU 연산 속도가 매우 빠름)
    hash = ((hash << 5) + hash) + c;

  return hash % HASH_TABLE_SIZE;
}

void init_hash_table(void) {
  pthread_mutex_init(&whitelist_table.hash_lock, NULL);
  pthread_mutex_init(&blacklist_table.hash_lock, NULL);
}

void insert_domain(HashTable *table, const char *domain, uint8_t status_code,
                   double ai_score) {
  unsigned int index = hash_function(domain);

  pthread_mutex_lock(&table->hash_lock);

  // 1. 이미 존재하는지 확인하고, 있으면 값만 덮어쓰기 (중복 원천 차단)
  HashNode *current = table->buckets[index];
  while (current != NULL) {
    if (strcmp(current->domain, domain) == 0) {
      current->status_code = status_code;
      current->ai_score = ai_score;
      pthread_mutex_unlock(&table->hash_lock);
      printf("중복 도메인 발견 -> 기존 도메인 노드에 status_code와 ai_score만 "
             "덮어씁니다.\n");
      return; // 💡 덮어썼으므로 새 노드 생성 없이 쿨하게 종료!
    }
    current = current->next;
  }

  // 2. 존재하지 않을 때만 새 노드 생성하여 맨 앞에 추가
  HashNode *new_node = (HashNode *)malloc(sizeof(HashNode));
  if (new_node == NULL) {
    perror("HashNode 공간 할당 실패");
    pthread_mutex_unlock(&table->hash_lock);
    return;
  }

  strncpy(new_node->domain, domain, sizeof(new_node->domain) - 1);
  new_node->domain[sizeof(new_node->domain) - 1] = '\0';
  new_node->status_code = status_code;
  new_node->ai_score = ai_score;

  new_node->next = table->buckets[index];
  table->buckets[index] = new_node;

  pthread_mutex_unlock(&table->hash_lock);
}

// [수정] 3번째 인자로 바구니 포인터(out_source)를 받음
int search_domain(HashTable *table, const char *domain, uint8_t *status_code,
                  double *ai_score) {
  unsigned int index = hash_function(domain);

  if (table->buckets[index] == NULL)
    return EMPTY_DOMAIN;

  pthread_mutex_lock(&table->hash_lock);

  HashNode *current = table->buckets[index];
  while (current != NULL) {
    if (strcmp(current->domain, domain) == 0) {

      // [핵심 추가 로직] 도메인을 찾았다면, 바구니에 출처 값을 쏙 담아줍니다!
      if (status_code != NULL)
        *status_code = current->status_code;
      if (ai_score != NULL)
        *ai_score = current->ai_score;

      pthread_mutex_unlock(&table->hash_lock);
      return FIND_DOMAIN;
    }
    current = current->next;
  }

  pthread_mutex_unlock(&table->hash_lock);
  return EMPTY_DOMAIN; // (참고: 기존 코드에 있던 EXIT_SUCCESS 리턴 버그도
                       // 이걸로 고쳐집니다)
}

void delete_domain(HashTable *table, const char *domain) {
  unsigned int index = hash_function(domain);
  pthread_mutex_lock(&table->hash_lock);

  HashNode *current = table->buckets[index];
  HashNode *prev = NULL;
  int is_deleted = 0; // 💡 [신규] 삭제 여부를 추적하는 깃발

  while (current != NULL) {
    if (strcmp(current->domain, domain) == 0) {
      HashNode *temp = current;
      if (prev == NULL) {
        table->buckets[index] = current->next;
      } else {
        prev->next = current->next;
      }
      free(temp);
      is_deleted = 1; // 💡 깃발을 들고
      break;          // 💡 쓸데없는 추가 검색 없이 즉시 루프 탈출!
    } else {
      prev = current;
      current = current->next;
    }
  }

  // 💡 루프를 다 돌았는데도 깃발이 안 들어져 있을 때만 "없다"고 출력
  if (is_deleted == 0)
    printf("해시테이블에 %s 이 없습니다. \n", domain);

  // 💡 return은 자물쇠를 풀고 난 최하단에서 한 번만 자연스럽게 처리
  pthread_mutex_unlock(&table->hash_lock);
}

void free_hash_table(HashTable *table) {
  pthread_mutex_lock(&table->hash_lock);

  for (int i = 0; i < HASH_TABLE_SIZE; i++) {
    HashNode *current = table->buckets[i];
    while (current != NULL) {
      HashNode *temp = current;
      current = current->next;
      free(temp); // 노드 메모리 반환
    }
    table->buckets[i] = NULL;
  }

  pthread_mutex_unlock(&table->hash_lock);

  // 더 이상 테이블을 쓰지 않으므로 자물쇠도 부숩니다.
  pthread_mutex_destroy(&table->hash_lock);
}

void clear_hash_table(HashTable *table) {
  // 1. 다른 워커들이 접근하지 못하도록 문을 잠금
  pthread_mutex_lock(&table->hash_lock);

  // 2. 바구니를 순회하며 기존 도메인(AI 분석 결과 등) 메모리를 싹 날림
  for (int i = 0; i < HASH_TABLE_SIZE; i++) {
    HashNode *current = table->buckets[i];
    while (current != NULL) {
      HashNode *temp = current;
      current = current->next;
      free(temp);
    }
    table->buckets[i] = NULL; // 바구니 텅 빈 상태로 초기화
  }

  // 3. 자물쇠를 부수지 않고 정상적으로 열어줌!
  pthread_mutex_unlock(&table->hash_lock);
}