#include "auth_session.h"
#include "hash_table.h"
#include "ipc_uds.h"
#include "packet_core.h"

pcap_t *global_sniff_handle = NULL;
PacketRingBuffer packet_queue;
volatile sig_atomic_t keep_running = 1;

void handle_sigint(int sig) {
  printf("\n[시스템] 종료 시그널 수신. 안전하게 자원을 정리합니다...\n");
  keep_running = 0; // 1. 퇴근 깃발 내림

  // 2. pcap_loop 강제 종료 (handle[0]가 캡처용 미러링 핸들이라 가정)
  if (global_sniff_handle != NULL)
    pcap_breakloop(global_sniff_handle);
}

int main(void) {
  init_hash_table();

  signal(SIGINT, handle_sigint);
  signal(SIGPIPE, SIG_IGN);

  srand(time(NULL));

  char errbuf[PCAP_ERRBUF_SIZE];
  char mir_dev[] = "eno2";
  char inject_dev[] = "eno4";

  pcap_t *handle[2];
  struct bpf_program fp;
  const char filter_name[] =
      "(src net 192.168.2.0 mask 255.255.255.0 and tcp dst port 80 and not dst "
      "host 192.168.3.243) "
      "or "
      "(dst net 192.168.2.0 mask 255.255.255.0 and udp src port 53)";

  Authorized_PC bypass_check;
  memset(&bypass_check, 0, sizeof(Authorized_PC));
  pthread_mutex_init(&bypass_check.timer_lock, NULL);
  pthread_cond_init(&bypass_check.interval, NULL);

  pthread_t uds_tid, sync_tid, expire_tid = 0;
  int state = 0;

  // ========== 패킷 큐 초기화(전역에 선언한 작업 큐) ==========
  packet_queue.head = 0;
  packet_queue.tail = 0;
  packet_queue.count = 0;
  pthread_mutex_init(&packet_queue.lock, NULL);
  pthread_cond_init(&packet_queue.cond, NULL);

  // ========== 일꾼 5명 소환!! ==========
  int NUM_WORKERS = 8;
  pthread_t workers[8];

  // worker_thread 지침서와 bypass_check(세션 정보)를 쥐여주고 투입
  for (int i = 0; i < NUM_WORKERS; i++) {
    state =
        pthread_create(&workers[i], NULL, worker_thread, (void *)&bypass_check);
    if (state != 0) {
      fprintf(stderr, "워커 스레드 %d번 생성 실패: %s\n", i, strerror(state));
      return EXIT_FAILURE;
    }
  }

  handle[0] = pcap_create(mir_dev, errbuf);
  if (handle[0] == NULL) {
    fprintf(stderr, "장치(%s) 캡처 준비 실패. %s\n", mir_dev, errbuf);
    return EXIT_FAILURE;
  }

  pcap_set_snaplen(handle[0], 65535);
  pcap_set_promisc(handle[0], 1);
  pcap_set_timeout(handle[0], 1);
  pcap_set_buffer_size(handle[0], 32 * 1024 * 1024); // 32MB로 버퍼 확장!

  if (pcap_activate(handle[0]) != 0) {
    fprintf(stderr, "pcap_activate 실패: %s\n", pcap_geterr(handle[0]));
    return EXIT_FAILURE;
  }

  global_sniff_handle = handle[0];

  handle[1] = pcap_create(inject_dev, errbuf);
  if (handle[1] == NULL) {
    fprintf(stderr, "인젝트 장치 캡처 준비 실패. %s\n", errbuf);
    // 필요시 메모리 해제 로직
    return EXIT_FAILURE;
  }
  pcap_set_snaplen(handle[1], 65535);
  // [핵심] 인젝션(송신) 병목을 막기 위한 32MB 대형 버퍼 설정
  pcap_set_buffer_size(handle[1], 32 * 1024 * 1024);

  if (pcap_activate(handle[1]) != 0) {
    fprintf(stderr, "인젝트 장치 활성화 실패: %s\n", pcap_geterr(handle[1]));
    pcap_close(handle[1]);
    return EXIT_FAILURE;
  }

  if (pcap_datalink(handle[0]) != DLT_EN10MB) {
    fprintf(stderr, "이더넷 장비가 아닙니다.\n");
    pcap_close(handle[1]);
    pcap_close(handle[0]);
    return EXIT_FAILURE;
  }

  if (pcap_datalink(handle[1]) != DLT_EN10MB) {
    fprintf(stderr, "이더넷 장비가 아닙니다.\n");
    pcap_close(handle[1]);
    pcap_close(handle[0]);
    return EXIT_FAILURE;
  }
  bypass_check.inject_handle = handle[1];

  if (pcap_compile(handle[0], &fp, filter_name, 1, PCAP_NETMASK_UNKNOWN) ==
      -1) {
    fprintf(stderr, "컴파일 실패. %s\n", pcap_geterr(handle[0]));
    pcap_close(handle[1]);
    pcap_close(handle[0]);
    return EXIT_FAILURE;
  }

  if (pcap_setfilter(handle[0], &fp) == -1) {
    fprintf(stderr, "필터규칙 적용실패. %s\n", pcap_geterr(handle[0]));
    pcap_freecode(&fp);
    pcap_close(handle[1]);
    pcap_close(handle[0]);
    return EXIT_FAILURE;
  }

  pcap_freecode(&fp);

  state = pthread_create(&uds_tid, NULL, uds_server_thread, &bypass_check);
  if (state != 0) {
    fprintf(stderr, "PC인증 스레드 생성 실패: %s\n", strerror(state));
    return EXIT_FAILURE;
  }
  pthread_detach(uds_tid);

  // 파이썬(sync_runner)을 켜기 '전'에 소켓이 미리 열려있어야 하므로 여기서
  // 켭니다.
  state = pthread_create(&sync_tid, NULL, domain_sync_thread, NULL);
  if (state != 0) {
    fprintf(stderr, "도메인 동기화 스레드 생성 실패: %s\n", strerror(state));
    return EXIT_FAILURE;
  }
  pthread_detach(sync_tid);

  // 파이썬 스크립트 실행을 통한 C 엔진 대기 (Blocking)
  printf("\n========= [시스템] 동기화 진행중 =========\n");
  system("/root/Captive_Web/venv/bin/python /root/Captive_Web/sync_runner.py");
  printf("========= [시스템] 동기화 완료! =========\n");

  printf("\n======= DB 동기화 값으로 프로세스를 시작합니다. =======\n"
         "출근시간: [%d시], 퇴근시간: [%d시], 인증만료: [%d초]\n\n",
         bypass_check.start_time, bypass_check.end_time,
         bypass_check.expire_interval);

  state = pthread_create(&expire_tid, NULL, expire_thread, &bypass_check);
  if (state != 0) {
    fprintf(stderr, "PC인증 초기화 스레드 생성 실패: %s\n", strerror(state));
    return EXIT_FAILURE;
  }
  pthread_detach(expire_tid);

  printf("\n==================== 패킷캡처 시작 ====================\n");
  printf("스니핑 장비: [%s], 인젝션 장비: [%s]\n", mir_dev, inject_dev);
  pcap_loop(handle[0], 0, packet_handler, (u_char *)&bypass_check);

  // ========== [종료 및 뒷정리 로직] ==========
  printf("\n엔진 종료 프로세스 시작...\n");
  pthread_cond_broadcast(&packet_queue.cond);

  for (int i = 0; i < NUM_WORKERS; i++)
    pthread_join(workers[i], NULL);

  printf("직원들 퇴근하세요!! [%d명]\n", NUM_WORKERS);

  if (handle[0])
    pcap_close(handle[0]);
  if (handle[1])
    pcap_close(handle[1]);

  printf("네트워크 인터페이스(pcap) 핸들 종료 완료.\n");

  pthread_mutex_destroy(&packet_queue.lock);
  pthread_cond_destroy(&packet_queue.cond);
  free_hash_table(&whitelist_table);
  free_hash_table(&blacklist_table);
  printf("해시테이블 메모리 정리 완료.\n");

  // 💡 [수정 포인트 4] UDS 소켓 찌꺼기 일괄 삭제
  // 프로세스 완전 종료 직전에 생성했던 모든 UDS 파일 경로를 청소하여
  // 다음 재실행 시 'Address already in use' 충돌을 원천 차단합니다.
  unlink(DOMAIN_SOCK_PATH);
  unlink(SOCK_PATH);
  unlink(TOKEN_SOCK_PATH);
  unlink(EXPIRE_IP_SOCK_PATH);
  unlink(LOG_SOCK_PATH);
  unlink(AI_SOCKET_PATH);
  printf("UDS 통신 소켓 파일 정리 완료.\n");

  printf("==================== 프로그램 안전 종료 ====================\n");

  return EXIT_SUCCESS;
}