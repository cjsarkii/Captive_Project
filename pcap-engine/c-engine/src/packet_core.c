#include "packet_core.h"
#include "auth_session.h"
#include "hash_table.h"
#include "inject_action.h"
#include "ipc_uds.h"

u_short csum(u_short *ptr, int nbytes) {
  register long sum;
  unsigned short oddbyte;
  register short answer;
  sum = 0;
  while (nbytes > 1) {
    sum += *ptr++;
    nbytes -= 2;
  }
  if (nbytes == 1) {
    oddbyte = 0;
    *((u_char *)&oddbyte) = *(u_char *)ptr;
    sum += oddbyte;
  }
  sum = (sum >> 16) + (sum & 0xffff);
  sum = sum + (sum >> 16);
  answer = (short)~sum;
  return (answer);
}

void packet_handler(u_char *internalpc_info, const struct pcap_pkthdr *pkthdr,
                    const u_char *packet) {
  // 1. 패킷 크기가 버퍼 한 칸의 최대치(1600)를 넘으면 쿨하게 버림 (오류 방지)
  if (pkthdr->caplen > MAX_PACKET_SIZE)
    return;

  // 2. 큐에 접근하기 위해 자물쇠를 잠금
  pthread_mutex_lock(&packet_queue.lock);

  // 3. 큐가 꽉 찼는지 확인 (1만 개 상자가 다 찼으면 어쩔 수 없이 패킷 드롭)
  if (packet_queue.count >= RING_BUFFER_SIZE) {
    // 이때 패킷 유실이 발생하지만, 워커 5명이 쳐내는 속도가 압도적으로 빨라서
    // 웬만해서는 1만 개가 다 차는 일은 발생하지 않습니다.
    pthread_mutex_unlock(&packet_queue.lock);
    return;
  }

  // 4. 데이터를 덮어씌울 배열의 빈 칸(인덱스) 지정
  int index = packet_queue.tail;

  // 5. 구조체 깊은 복사 (pkthdr 메타 정보 통째로 복사)
  packet_queue.buffer[index].pkthdr = *pkthdr;

  // 6. 패킷 데이터 복사 (malloc 없이 고정 배열 공간에 메모리만 쓱 덮어씌움!)
  memcpy(packet_queue.buffer[index].packet_data, packet, pkthdr->caplen);

  // 7. 인덱스 이동 (핵심 로직: +1을 하되, 10000이 되면 다시 0으로 돌아감)
  packet_queue.tail = (packet_queue.tail + 1) % RING_BUFFER_SIZE;
  packet_queue.count++; // 대기 중인 작업 개수 1 증가

  // 8. 잠들어 있는 워커 스레드 5명 중 1명에게 "일감 들어왔다!"고 알람을 울림
  pthread_cond_signal(&packet_queue.cond);

  // 9. 자물쇠 풀고 바로 다음 패킷 잡으러 빛의 속도로 복귀
  pthread_mutex_unlock(&packet_queue.lock);
}

void check_blacklist_site(OriginPacketInfo *origin, Authorized_PC *pc_info,
                          const u_char *packet, LogData *log_data) {
  int ip_end_len = ntohs(origin->i_hdr->ip_len);
  int ip_hdr_len = (origin->i_hdr->ip_hl) * 4;
  int tcp_hdr_len = (origin->t_hdr->th_off) * 4;
  int payload_len = ip_end_len - (ip_hdr_len + tcp_hdr_len);

  if (payload_len <= 0)
    return;

  char *payload_start = (char *)origin->t_hdr + tcp_hdr_len;
  char *host_start = memmem(payload_start, payload_len, "Host: ", 6);

  if (host_start == NULL)
    return;

  // 도메인 추출
  host_start += strlen("Host: ");
  int remaining_len = payload_len - (host_start - payload_start);
  if (remaining_len <= 0)
    return;

  char *host_end = memchr(host_start, '\r', remaining_len);
  if (host_end == NULL)
    return;

  int host_len = host_end - host_start;
  if (host_len > 511)
    host_len = 511;

  char target_url[512] = {0};
  memcpy(target_url, host_start, host_len);
  target_url[host_len] = '\0';

  // 도메인 정규화 (소문자 변환)
  for (int i = 0; i < host_len; i++) {
    target_url[i] = tolower(target_url[i]);
  }

  // "www." 제거
  char *search_url = target_url;
  if (strncmp(search_url, "www.", 4) == 0)
    search_url += 4;

  // 💡 파싱된 도메인을 log_data 구조체에 안전하게 복사
  strncpy(log_data->url, search_url, sizeof(log_data->url) - 1);
  log_data->url[sizeof(log_data->url) - 1] = '\0';

  uint8_t ip_end_value = ((uint8_t *)&origin->i_hdr->ip_src.s_addr)[3];

  uint8_t status_code = LOG_PENDING;
  double ai_score = -1.0;

  // =================================================================
  // 라우팅 1단계: 화이트리스트 검사
  // =================================================================
  if (search_domain(&whitelist_table, search_url, &status_code, &ai_score) ==
      FIND_DOMAIN) {
    if (status_code == LOG_AI_DOUBT_PASS) {
      pthread_mutex_lock(&pc_info->timer_lock);
      pc_info->authorized_ip[ip_end_value].token = rand();
      u_int token = pc_info->authorized_ip[ip_end_value].token;
      pthread_mutex_unlock(&pc_info->timer_lock);

      send_token(token);
      send_doubt_to_client(pc_info->inject_handle, origin, packet, token,
                           target_url);

      // 💡 로그 발송 대신 구조체 상태값 세팅
      log_data->type = "LOG_NORMAL";
      log_data->status = status_code;
      log_data->ai_score = ai_score;

      send_rst_to_server(pc_info->inject_handle, origin, packet);
      return;
    }

    if (payload_len >= 4 && strncmp(payload_start, "GET ", 4) == 0 &&
        memmem(payload_start, payload_len, "Accept: text/html", 17) != NULL) {

      int is_refresh = (memmem(payload_start, payload_len,
                               "Cache-Control: max-age=0", 24) != NULL) ||
                       (memmem(payload_start, payload_len,
                               "Cache-Control: no-cache", 23) != NULL);

      if (!is_refresh) {
        if (memmem(payload_start, payload_len, "Referer: ", 9) != NULL)
          return;
      }
      pc_info->authorized_ip[ip_end_value].last_log_time = time(NULL);

      // 💡 로그 발송 대신 구조체 상태값 세팅
      log_data->type = "LOG_NORMAL";
      log_data->status = status_code;
      log_data->ai_score = ai_score;
    }
    return; // 화이트리스트면 패스
  }

  // =================================================================
  // 라우팅 2단계: 블랙리스트 검사
  // =================================================================
  else if (search_domain(&blacklist_table, search_url, &status_code,
                         &ai_score) == FIND_DOMAIN) {
    pthread_mutex_lock(&pc_info->timer_lock);
    pc_info->authorized_ip[ip_end_value].token = rand();
    u_int token = pc_info->authorized_ip[ip_end_value].token;
    pthread_mutex_unlock(&pc_info->timer_lock);

    send_token(token);

    if (status_code == LOG_AI_DOUBT_BLOCK) {
      send_doubt_to_client(pc_info->inject_handle, origin, packet, token,
                           target_url);
    } else {
      send_blocked_to_client(pc_info->inject_handle, origin, packet, token,
                             target_url);
    }

    if (origin->inject_flag == -1)
      return;

    // 💡 로그 발송 대신 구조체 상태값 세팅
    log_data->type = "LOG_BLOCK";
    log_data->status = status_code;
    log_data->ai_score = ai_score;

    send_rst_to_server(pc_info->inject_handle, origin, packet);
    return;
  }

  // =================================================================
  // 라우팅 3단계: 미지의 도메인 (AI 판단 대기)
  // =================================================================
  else if (payload_len >= 4 && strncmp(payload_start, "GET ", 4) == 0 &&
           memmem(payload_start, payload_len, "Accept: text/html", 17) !=
               NULL) {

    int is_refresh = (memmem(payload_start, payload_len,
                             "Cache-Control: max-age=0", 24) != NULL) ||
                     (memmem(payload_start, payload_len,
                             "Cache-Control: no-cache", 23) != NULL);

    if (!is_refresh) {
      if (memmem(payload_start, payload_len, "Referer: ", 9) != NULL)
        return;
    }
    pc_info->authorized_ip[ip_end_value].last_log_time = time(NULL);

    pthread_mutex_lock(&pc_info->timer_lock);
    pc_info->authorized_ip[ip_end_value].token = rand();
    u_int token = pc_info->authorized_ip[ip_end_value].token;
    pthread_mutex_unlock(&pc_info->timer_lock);

    send_token(token);
    send_domain_to_ai(search_url, log_data->ip);
    send_analyzing_page(pc_info->inject_handle, origin, packet, token,
                        search_url);

    // 💡 로그 발송 대신 구조체 상태값 세팅 (미지 도메인 접속 시도 기록)
    log_data->type = "LOG_UNKNOWN";
    log_data->status = LOG_PENDING;
    log_data->ai_score = -1.0;

    send_rst_to_server(pc_info->inject_handle, origin, packet);
    return;
  }
}

int check_ip_and_mac(OriginPacketInfo *origin, Authorized_PC *pc_info,
                     uint8_t ip_end_value) {
  if (pc_info->authorized_ip[ip_end_value].is_active == 1) {
    if (memcmp(pc_info->authorized_ip[ip_end_value].mac_addr,
               origin->e_hdr->ether_shost, ETHER_ADDR_LEN) == 0) {
      pc_info->authorized_ip[ip_end_value].last_active_time = time(NULL);
      return INFO_IP_MAC_OK;
    } else
      return INFO_MAC_ERR;
  }

  memcpy(pc_info->authorized_ip[ip_end_value].mac_addr_cache,
         origin->e_hdr->ether_shost, ETHER_ADDR_LEN);
  return INFO_IP_MAC_NOT_YET;
}
void *worker_thread(void *arg) {
  Authorized_PC *chkinfo = (Authorized_PC *)arg;

  // 일꾼(스레드)은 프로그램이 종료될 때까지 무조건 무한 루프!
  while (keep_running) {
    // 다음 스레드가 지연되지않도록 가져온 정보를 담을 가방
    PacketNode local_node;

    // 큐에서 패킷 수령
    pthread_mutex_lock(&packet_queue.lock);

    // 큐가 비어있으면서 달리는 중일 때만 잠듦
    while (packet_queue.count == 0 && keep_running)
      pthread_cond_wait(&packet_queue.cond, &packet_queue.lock);

    // 만약 비상벨(broadcast)을 듣고 깼는데 깃발이 0이면,
    // 큐에서 패킷을 빼지 말고 자물쇠 풀고 즉시 루프 탈출(퇴근)
    if (!keep_running) {
      pthread_mutex_unlock(&packet_queue.lock);
      break;
    }

    int index = packet_queue.head;
    local_node.pkthdr = packet_queue.buffer[index].pkthdr;
    // malloc 없이 큐의 고정 배열에서 스레드 개인 배낭으로 즉시 메모리 복사
    memcpy(local_node.packet_data, packet_queue.buffer[index].packet_data,
           local_node.pkthdr.caplen);

    // 다음 작업물을 가리키도록 인덱스 이동 후 대기열 개수 차감
    packet_queue.head = (packet_queue.head + 1) % RING_BUFFER_SIZE;
    packet_queue.count--;

    pthread_mutex_unlock(&packet_queue.lock);

    const struct pcap_pkthdr *pkthdr = &local_node.pkthdr;
    const u_char *packet = local_node.packet_data;

    struct ether_header *e_hdr = (struct ether_header *)packet;

    // IPv4가 아니면 다음 패킷으로 (return이 아닌 continue!)
    if (ntohs(e_hdr->ether_type) != ETHERTYPE_IP)
      continue;

    struct ip *i_hdr = (struct ip *)(packet + sizeof(struct ether_header));
    // 💡 inet_ntoa의 버퍼 덮어쓰기 방지를 위해 즉시 로컬 배열에 복사!
    char src_ip_buf[16];
    char dst_ip_buf[16];
    strncpy(src_ip_buf, inet_ntoa(i_hdr->ip_src), 15);
    src_ip_buf[15] = '\0';
    strncpy(dst_ip_buf, inet_ntoa(i_hdr->ip_dst), 15);
    dst_ip_buf[15] = '\0';

    // 💡 재섭님의 아이디어: 스레드가 패킷을 잡자마자 구조체로 깔끔하게 초기화!
    LogData log_data;
    memset(&log_data, 0, sizeof(LogData));
    log_data.type = NULL;
    log_data.status = LOG_PENDING;
    log_data.ai_score = -1.0;

    OriginPacketInfo pktinfo;
    memset(&pktinfo, 0, sizeof(OriginPacketInfo));
    pktinfo.e_hdr = e_hdr;
    pktinfo.i_hdr = i_hdr;

    // 페이로드(내용물) 존재 여부 최우선 확인
    int ip_hdr_len = (i_hdr->ip_hl) * 4;
    if (i_hdr->ip_p == IPPROTO_TCP) {
      struct tcphdr *t_hdr =
          (struct tcphdr *)(packet + sizeof(struct ether_header) + ip_hdr_len);
      pktinfo.t_hdr = t_hdr;

      int ip_end_len = ntohs(i_hdr->ip_len);
      int tcp_hdr_len = (t_hdr->th_off) * 4;
      int payload_len = ip_end_len - (ip_hdr_len + tcp_hdr_len);

      // 내용물이 없는 껍데기 패킷(SYN, ACK 등)은 검사 없이 즉시 패스
      if (payload_len <= 0)
        continue;

      pktinfo.data_size = payload_len;
      char *payload_start = (char *)t_hdr + tcp_hdr_len;

      // 인가된 PC(사내 직원) 여부 검사
      uint8_t ip_end_value = ((uint8_t *)&i_hdr->ip_src.s_addr)[3];

      pthread_mutex_lock(&chkinfo->timer_lock);
      int is_authorized = check_ip_and_mac(&pktinfo, chkinfo, ip_end_value);
      pthread_mutex_unlock(&chkinfo->timer_lock);

      // 정상 인증된 PC라면 안심하고 블랙리스트 URL 검사소로 넘김
      if (is_authorized == INFO_IP_MAC_OK) {
        strcpy(log_data.ip, src_ip_buf); // TCP는 출발지가 사내 PC

        // 💡 함수에 구조체 포인터를 넘겨서 로그 데이터를 채워오게 만듦
        check_blacklist_site(&pktinfo, chkinfo, packet, &log_data);

        // 💡 핵심: 인증된 PC의 처리가 끝났으므로 미인증 처리 로직을 건너뛰고
        // 단일 로깅 지점으로 "순간이동(점프)" 합니다!
        goto SINGLE_LOGGING_POINT;
      }

      // 미인증 PC 처리
      // HTTP GET 요청이 아니면 302 리디렉션을 줄 수 없으므로 RST로 연결만 끊음
      if (payload_len < 4 || strncmp(payload_start, "GET ", 4) != 0) {
        send_rst_to_server(chkinfo->inject_handle, &pktinfo, packet);
        continue;
      }

      // 스레드가 작업을 시작한 시간이 아닌, 패킷이 랜카드에 찍힌 '원본 시간'
      // 사용
      time_t now = pkthdr->ts.tv_sec;

      pthread_mutex_lock(&chkinfo->timer_lock);

      // 🚨 스트레스 테스트 시에는 이 2초 제한 로직(if문 4줄)을 통째로 주석
      // 처리하세요! 🚨
      // if (now - chkinfo->authorized_ip[ip_end_value].last_redir_time < 2) {
      //   pthread_mutex_unlock(&chkinfo->timer_lock);
      //   send_rst_to_server(chkinfo->inject_handle, &pktinfo, packet);
      //   continue;
      // }

      // 2초가 지났다면 차단 시간을 갱신하고 고유 토큰(난수) 발급
      chkinfo->authorized_ip[ip_end_value].last_redir_time = now;
      chkinfo->authorized_ip[ip_end_value].token = rand();
      u_int token = chkinfo->authorized_ip[ip_end_value].token;

      pthread_mutex_unlock(&chkinfo->timer_lock);

      // 백엔드로 토큰 정보 전송
      send_token(token);
      strcpy(log_data.ip, src_ip_buf);

      // 비정상 접근 사유에 따른 맞춤형 302 리디렉션 발사
      if (is_authorized == INFO_MAC_ERR) {
        printf("[경고] MAC주소 불일치 (IP 변조 의심): [%s]\n",
               inet_ntoa(i_hdr->ip_src));
        send_ban_page(chkinfo->inject_handle, &pktinfo, packet, token,
                      "인증PC의 MAC주소와 다릅니다.");
        send_mac_err_to_backend(src_ip_buf, e_hdr->ether_shost);
      } else if (is_authorized == INFO_IP_MAC_NOT_YET) {
        printf("미인증PC: [%s] >>> 인증포털로 리디렉션\n", src_ip_buf);
        send_redir_to_client(chkinfo->inject_handle, &pktinfo, packet, token);
      }

      if (pktinfo.inject_flag == -1) {
        printf("클라이언트에게 패킷(리디렉션) 전송 실패\n");
        continue;
      }

      // 클라이언트에게 302를 줬으니, 진짜 서버 쪽으로는 RST를 날려 세션 강제
      // 종료
      send_rst_to_server(chkinfo->inject_handle, &pktinfo, packet);
      continue;
    } else if (i_hdr->ip_p == IPPROTO_UDP) {
      // 비정상적으로 짧은 패킷 메모리 참조 방지 (이더넷 + IP + UDP 8B + DNS 헤더 12B)
      if (pkthdr->caplen < sizeof(struct ether_header) + ip_hdr_len + 20)
        continue;

      struct udphdr *u_hdr =
          (struct udphdr *)(packet + sizeof(struct ether_header) + ip_hdr_len);
      char *dns_payload = (char *)u_hdr + 8;

      int rcode = dns_payload[3] & 0x0F;
      if (rcode != 3)
        continue;

      // 도메인 파싱
      char *query = dns_payload + 12;
      int pos = 0;
      int url_len = 0;

      while (query[pos] != 0 && url_len < 510) {
        int label_len = query[pos++];
        for (int i = 0; i < label_len && url_len < 510; i++) {
          log_data.url[url_len++] = query[pos++];
        }
        if (query[pos] != 0 && url_len < 510) {
          log_data.url[url_len++] = '.';
        }
      }
      log_data.url[url_len] = '\0';

      // BPF 필터가 (dst net 192.168.2.0/24 and udp src port 53)을 보장하므로 dst를 그대로 사용
      strcpy(log_data.ip, dst_ip_buf);
      uint8_t ip_end_value = ((uint8_t *)&i_hdr->ip_dst.s_addr)[3];

      pthread_mutex_lock(&chkinfo->timer_lock);
      int is_active = chkinfo->authorized_ip[ip_end_value].is_active;
      pthread_mutex_unlock(&chkinfo->timer_lock);

      log_data.status = LOG_DGA;

      if (is_active == 1) {
        // 인증 PC: DB 세션에서 MAC을 조인하므로 파싱 생략
        log_data.type = "LOG_DNS_ERROR";
        printf(">>> [Gate 1] 인증PC UDP DGA 감지 (IP: %s, URL: %s)\n",
               log_data.ip, log_data.url);
      } else {
        // 미인증 PC: 이 경우에만 패킷 목적지 MAC 추출
        log_data.type = "LOG_UNAUTH_DNS";
        snprintf(log_data.mac, sizeof(log_data.mac),
                 "%02x:%02x:%02x:%02x:%02x:%02x",
                 e_hdr->ether_dhost[0], e_hdr->ether_dhost[1],
                 e_hdr->ether_dhost[2], e_hdr->ether_dhost[3],
                 e_hdr->ether_dhost[4], e_hdr->ether_dhost[5]);
        printf(">>> [Gate 1] 미인증PC UDP DGA 감지 (IP: %s, MAC: %s, URL: %s)\n",
               log_data.ip, log_data.mac, log_data.url);
      }

      goto SINGLE_LOGGING_POINT;
    }

  // 💡 3. 단일 로깅 지점 (루프 마지막에서 딱 한 번 실행)
  SINGLE_LOGGING_POINT:
    if (log_data.type != NULL)
      send_log_to_backend(log_data.type, log_data.ip, log_data.url,
                          log_data.status, log_data.ai_score, log_data.mac);

    continue; // 다음 패킷 잡으러 루프의 처음으로 복귀
  }

  // 각 워커가 자기 주머니(__thread)에 있는 소켓을 스스로 닫고 퇴근!
  close_thread_local_sockets();
  return NULL; // 무한 루프가 깨지는 프로그램 종료 시에만 안전하게 스레드 반환
}

void *domain_sync_thread(void *args) {
  int serv_fd, clnt_fd;
  struct sockaddr_un addr;
  char buffer[4096];
  char leftover[8192] = {0}; // 잘린 문자열을 이어붙일 넉넉한 예비 버퍼

  serv_fd = socket(AF_UNIX, SOCK_STREAM, 0);
  unlink(DOMAIN_SOCK_PATH); // 기존 소켓 파일 찌꺼기 청소

  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  strncpy(addr.sun_path, DOMAIN_SOCK_PATH, sizeof(addr.sun_path) - 1);

  bind(serv_fd, (struct sockaddr *)&addr, sizeof(addr));
  listen(serv_fd, 5);

  printf("[SYNC] 도메인 동기화/실시간 갱신 대기 중... (%s)\n",
         DOMAIN_SOCK_PATH);

  // [외부 루프] 파이썬 클라이언트 접속 대기
  while (1) {
    clnt_fd = accept(serv_fd, NULL, NULL);
    if (clnt_fd == -1)
      continue;

    memset(leftover, 0,
           sizeof(leftover)); // 새 클라이언트 접속 시 잔여 버퍼 초기화

    // [내부 루프] 데이터 수신 (스트림 방식)
    while (1) {
      memset(buffer, 0, sizeof(buffer));
      int bytes_read = recv(clnt_fd, buffer, sizeof(buffer) - 1, 0);

      if (bytes_read <= 0)
        break; // 접속 끊김

      // 1. 방금 받은 데이터를 기존 찌꺼기 버퍼 뒤에 이어붙임
      strncat(leftover, buffer, sizeof(leftover) - strlen(leftover) - 1);
      // int remaining_space = sizeof(leftover) - strlen(leftover) - 1;
      // if (remaining_space < sizeof(buffer)) {
      //   // 버퍼가 꽉 찼는데 개행이 안 왔다면 비정상 패킷으로 간주하고 초기화
      //   memset(leftover, 0, sizeof(leftover));
      // } else
      //   strncat(leftover, buffer, remaining_space);

      char *newline_pos;
      // 2. 버퍼 안에 개행문자('\n')가 있는 동안 계속 한 줄씩 뽑아냄
      while ((newline_pos = strchr(leftover, '\n')) != NULL) {
        *newline_pos = '\0'; // 개행 문자를 널 문자로 바꿔서 문자열을 끝냄
        char *line = leftover;

        // 3. 통신 규칙 파싱
        if (strncmp(line, "CLEAR_ALL", 9) == 0) {
          // 💡 파이썬에서 초기화 명령을 내리면 자물쇠 잠그고 1밀리초 만에 싹
          // 비움
          clear_hash_table(&whitelist_table);
          clear_hash_table(&blacklist_table);
          printf("[SYNC] 해시테이블 초기화 완료! 새 데이터를 받을 준비가 "
                 "되었습니다.\n");
        } else if (strncmp(line, "END", 3) == 0) {
          printf("[SYNC] 도메인 리스트 갱신 완료!\n");
        } else if (strncmp(line, "DW:", 3) == 0) {
          delete_domain(&whitelist_table, line + 3);
          printf(" -> [삭제] 화이트리스트: %s\n", line + 3);
        } else if (strncmp(line, "DB:", 3) == 0) {
          delete_domain(&blacklist_table, line + 3);
          printf(" -> [삭제] 블랙리스트: %s\n", line + 3);
        } else {
          // [새로운 포맷 파싱] W:상태코드:AI점수:도메인 (예:
          // W:2:-1.0:naver.com)
          char list_type;
          int status_code;
          double ai_score;
          char domain_name[256];

          // 4개의 인자를 성공적으로 파싱했다면
          if (sscanf(line, "%c:%d:%lf:%255s", &list_type, &status_code,
                     &ai_score, domain_name) == 4) {

            // 해시테이블에 삽입 (utils.h, hash.c의 약속대로 계급과 점수를
            // 꽂아줌)
            if (list_type == 'W') {
              insert_domain(&whitelist_table, domain_name, (uint8_t)status_code,
                            ai_score);
              printf(" -> [추가] 화이트리스트 (상태코드:%d): %s\n", status_code,
                     domain_name);
            } else if (list_type == 'B') {
              insert_domain(&blacklist_table, domain_name, (uint8_t)status_code,
                            ai_score);
              printf(" -> [추가] 블랙리스트 (상태코드:%d): %s\n", status_code,
                     domain_name);
            }
          }
        } // <-- else 블록 끝

        // 4. 처리한 줄을 빼고 나머지 뒷부분을 버퍼 맨 앞으로 당겨옴 (무조건
        // 실행)
        memmove(leftover, newline_pos + 1, strlen(newline_pos + 1) + 1);

      } // <-- 안쪽 while 끝

    } // <-- recv 루프 끝

    close(clnt_fd);
  } // <-- accept 루프 끝

  close(serv_fd);
  return NULL;
}