#include "ipc_uds.h"
#include "auth_session.h"
#include "hash_table.h"

// __thread 키워드: 스레드 5명이 똑같은 변수명을 쓰지만,
// 실제 메모리(소켓)는 각자 독립적으로 1개씩 영구적으로 가짐!
__thread int local_log_sock = -1;
__thread int local_token_sock = -1;
__thread int ai_eval_sock = -1;

void send_token(u_int token) {
  char buffer[64] = {0};

  // 1. 소켓이 없는 '최초 1회'에만 연결 수행
  if (local_token_sock == -1) {
    local_token_sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (local_token_sock == -1) {
      perror("토큰전송 소켓 생성 실패");
      return;
    }

    struct sockaddr_un wr_token;
    memset(&wr_token, 0, sizeof(wr_token));
    wr_token.sun_family = AF_UNIX;
    strncpy(wr_token.sun_path, TOKEN_SOCK_PATH, sizeof(wr_token.sun_path) - 1);

    if (connect(local_token_sock, (struct sockaddr *)&wr_token,
                sizeof(wr_token)) == -1) {
      // 연결 실패 시 소켓을 닫고 리셋 (파이썬 서버가 아직 안 켜졌을 수 있음)
      close(local_token_sock);
      local_token_sock = -1;
      return;
    }
  }

  // 2. 포장 및 전송 (이미 열려있는 파이프에 쏘기만 함)
  snprintf(buffer, sizeof(buffer), "%u\n", token);

  // 3. 파이썬 백엔드가 죽거나 끊어지면 write가 실패하므로, 이때만 소켓 닫고
  // 초기화
  if (write(local_token_sock, buffer, strlen(buffer)) <= 0) {
    close(local_token_sock);
    local_token_sock = -1;
  }
  // 성공 시에는 close(local_token_sock); 를 절대 하지 않고 함수 종료!
}

// 파이썬 백엔드로 활동 로그(차단/허용)를 전송하는 함수
void send_log_to_backend(const char *log_type, const char *client_ip,
                         const char *target_url, uint8_t status_code,
                         double ai_score, const char *client_mac) {
  char buffer[1024] = {0};

  // 1. 최초 1회 소켓 연결 (기존 코드 그대로 유지)
  if (local_log_sock == -1) {
    local_log_sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (local_log_sock == -1)
      return;

    struct sockaddr_un wr_log;
    memset(&wr_log, 0, sizeof(wr_log));
    wr_log.sun_family = AF_UNIX;
    strncpy(wr_log.sun_path, LOG_SOCK_PATH, sizeof(wr_log.sun_path) - 1);

    if (connect(local_log_sock, (struct sockaddr *)&wr_log, sizeof(wr_log)) ==
        -1) {
      close(local_log_sock);
      local_log_sock = -1;
      return;
    }
  }

  // 2. MAC이 채워져 있을 때(미인증 DGA)만 6번째 인자로 붙여서 전송
  if (client_mac != NULL && client_mac[0] != '\0') {
    snprintf(buffer, sizeof(buffer), "%s %s %s %d %.2f %s\n", log_type,
             client_ip, target_url, status_code, ai_score, client_mac);
  } else {
    snprintf(buffer, sizeof(buffer), "%s %s %s %d %.2f\n", log_type, client_ip,
             target_url, status_code, ai_score);
  }

  if (write(local_log_sock, buffer, strlen(buffer)) <= 0) {
    close(local_log_sock);
    local_log_sock = -1;
  }
}

void send_mac_err_to_backend(const char *client_ip, const uint8_t *mac_addr) {
  int log_sock = socket(AF_UNIX, SOCK_STREAM, 0);
  if (log_sock < 0)
    return;

  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  strncpy(addr.sun_path, LOG_SOCK_PATH, sizeof(addr.sun_path) - 1);

  if (connect(log_sock, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
    char log_msg[128];
    // 형식: LOG_MAC_ERR 192.168.2.10 AA:BB:CC:DD:EE:FF
    snprintf(log_msg, sizeof(log_msg),
             "LOG_MAC_ERR %s %02X:%02X:%02X:%02X:%02X:%02X\n", client_ip,
             mac_addr[0], mac_addr[1], mac_addr[2], mac_addr[3], mac_addr[4],
             mac_addr[5]);

    send(log_sock, log_msg, strlen(log_msg), 0);
  }
  close(log_sock);
}
void send_domain_to_ai(const char *domain, const char *client_ip) {
  if (ai_eval_sock == -1) {
    ai_eval_sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (ai_eval_sock < 0)
      return;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, AI_SOCKET_PATH, sizeof(addr.sun_path) - 1);

    if (connect(ai_eval_sock, (struct sockaddr *)&addr, sizeof(addr)) == -1) {
      close(ai_eval_sock);
      ai_eval_sock = -1;
      return;
    }
  }

  char buffer[1024];
  // 파이썬이 쪼개기 쉽게 "도메인 IP\n" 포맷으로 조립
  snprintf(buffer, sizeof(buffer), "%s %s\n", domain, client_ip);

  if (send(ai_eval_sock, buffer, strlen(buffer), MSG_NOSIGNAL) <= 0) {
    close(ai_eval_sock);
    ai_eval_sock = -1;
  }
}

void close_thread_local_sockets(void) {
  if (local_log_sock != -1) {
    close(local_log_sock);
    local_log_sock = -1;
  }
  if (local_token_sock != -1) {
    close(local_token_sock);
    local_token_sock = -1;
  }
  if (ai_eval_sock != -1) {
    close(ai_eval_sock);
    ai_eval_sock = -1;
  }
}

void *uds_server_thread(void *arg) {
  Authorized_PC *pc_ip_check = (Authorized_PC *)arg;
  int serv_fd, clnt_fd;
  struct sockaddr_un read_value;
  char buf[128];

  if (strlen(SOCK_PATH) > sizeof(read_value.sun_path) - 1) {
    fprintf(stderr,
            "UDS 스레드 에러: 경로설정을 다시하세요. (경로지정 최대 글자수: "
            "[%ld])\n",
            sizeof(read_value.sun_path) - 1);
    return NULL;
  }

  serv_fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (serv_fd == -1) {
    perror("UDS 스레드: 소켓 생성 실패");
    return NULL;
  }

  unlink(SOCK_PATH);

  memset(buf, 0, sizeof(buf));
  memset(&read_value, 0, sizeof(read_value));
  read_value.sun_family = AF_UNIX;
  strncpy(read_value.sun_path, SOCK_PATH, sizeof(read_value.sun_path) - 1);

  if (bind(serv_fd, (struct sockaddr *)&read_value, sizeof(read_value)) == -1) {
    perror("UDS 스레드: 경로[%s]와 매핑 실패");
    close(serv_fd);
    return NULL;
  }

  if (listen(serv_fd, 5) == -1) {
    perror("UDS 스레드: 리슨 실패");
    close(serv_fd);
    return NULL;
  }

  // printf("UDS 스레드: 클라이언트 대기중... 경로: [%s]\n", SOCK_PATH);

  while (1) {
    clnt_fd = accept(serv_fd, NULL, NULL);
    if (clnt_fd == -1) {
      perror("UDS 스레드: 클라이언트 접근 실패");
      continue;
    }

    int recv_data = read(clnt_fd, buf, sizeof(buf) - 1);
    if (recv_data == 0) {
      printf("USD 스레드: pcap 백엔드 연결신호 감지\n");
      close(clnt_fd);
      continue;
    } else if (recv_data < 0) {
      perror("UDS 스레드: 정보 읽기 실패");
      close(clnt_fd);
      continue;
    }

    buf[recv_data] = '\0';
    buf[strcspn(buf, "\r\n")] = '\0';

    if (strncmp(buf, "GETMAC ", 7) == 0) {
      int target_ip = atoi(buf + 7);
      if (target_ip > 0 && target_ip < 254) {
        char mac_resp[32] = {0};

        pthread_mutex_lock(&pc_ip_check->timer_lock);
        struct ether_addr *mac_ptr =
            (struct ether_addr *)pc_ip_check->authorized_ip[target_ip]
                .mac_addr_cache;

        uint8_t empty_mac[6] = {0};
        if (memcmp(mac_ptr->ether_addr_octet, empty_mac, ETHER_ADDR_LEN) == 0)
          strcpy(mac_resp, "00:00:00:00:00:00");
        else
          strcpy(mac_resp, ether_ntoa(mac_ptr));
        pthread_mutex_unlock(&pc_ip_check->timer_lock);

        write(clnt_fd, mac_resp, strlen(mac_resp));
      }
    } else if (strncmp(buf, "AUTH ", 5) == 0) {
      char command[16] = {0};
      int ip_val = -1;
      char mac_str[20] = {0};

      if (sscanf(buf, "%15s %d %19s", command, &ip_val, mac_str) >= 2) {
        if (ip_val > 0 && ip_val < 254) {

          pthread_mutex_lock(&pc_ip_check->timer_lock);
          pc_ip_check->authorized_ip[ip_val].is_active = 1;
          pc_ip_check->authorized_ip[ip_val].last_active_time = time(NULL);

          struct ether_addr *mac_ptr = ether_aton(mac_str);
          if (mac_ptr != NULL) {
            memcpy(pc_ip_check->authorized_ip[ip_val].mac_addr,
                   mac_ptr->ether_addr_octet, ETHER_ADDR_LEN);
          }
          pthread_mutex_unlock(&pc_ip_check->timer_lock);
          printf("UDS 스레드: [인증 및 MAC바인딩 완료], [IP: 192.168.2.%d], "
                 "[MAC: %s]\n",
                 ip_val, mac_str);
        }
      }
    } else if (strncmp(buf, "DEL ", 4) == 0) {
      int target_ip = atoi(buf + 4);
      if (target_ip > 0 && target_ip < 254) {
        pthread_mutex_lock(&pc_ip_check->timer_lock);

        pc_ip_check->authorized_ip[target_ip].is_active = 0; // 인증 해제
        memset(pc_ip_check->authorized_ip[target_ip].mac_addr, 0,
               ETHER_ADDR_LEN); // 기존 MAC 바인딩 지우기
        pthread_mutex_unlock(&pc_ip_check->timer_lock);

        printf("UDS 스레드: [중복 로그인 감지] IP: 192.168.2.%d 기존인증 "
               "해제됨\n",
               target_ip);
      }
    } else if (strncmp(buf, "KICK ", 5) == 0) {
      int target_ip = atoi(buf + 5);
      if (target_ip > 0 && target_ip < 254) {
        pthread_mutex_lock(&pc_ip_check->timer_lock);
        pc_ip_check->authorized_ip[target_ip].is_active = 0;
        memset(pc_ip_check->authorized_ip[target_ip].mac_addr, 0,
               ETHER_ADDR_LEN);
        pthread_mutex_unlock(&pc_ip_check->timer_lock);

        printf("UDS 스레드: [관리자 강제 퇴출] IP: 192.168.2.%d 인증 해제됨\n",
               target_ip);
      }
    } else if (strncmp(buf, "CLEAR_IPS", 9) == 0) {
      pthread_mutex_lock(&pc_ip_check->timer_lock);
      for (int i = 0; i < 256; i++) {
        pc_ip_check->authorized_ip[i].is_active = 0;
        pc_ip_check->authorized_ip[i].last_active_time = 0;
        memset(pc_ip_check->authorized_ip[i].mac_addr, 0, ETHER_ADDR_LEN);
      }
      pthread_mutex_unlock(&pc_ip_check->timer_lock);
      printf("UDS 스레드: [SYNC] PC 인증 배열 초기화\n");
    } else if (strncmp(buf, "RESTORE ", 8) == 0) {
      char command[16] = {0};
      int ip_val = -1;
      char mac_str[20] = {0};

      if (sscanf(buf, "%15s %d %19s", command, &ip_val, mac_str) >= 2) {
        if (ip_val > 0 && ip_val < 254) {
          pthread_mutex_lock(&pc_ip_check->timer_lock);

          pc_ip_check->authorized_ip[ip_val].is_active = 1;
          pc_ip_check->authorized_ip[ip_val].last_active_time = time(NULL);

          struct ether_addr *mac_ptr = ether_aton(mac_str);
          if (mac_ptr != NULL) {
            memcpy(pc_ip_check->authorized_ip[ip_val].mac_addr,
                   mac_ptr->ether_addr_octet, ETHER_ADDR_LEN);
            printf("UDS 스레드: [현재 DB에 인증된 PC정보 복구 완료] IP: "
                   "192.168.2.%d, MAC: "
                   "%s\n",
                   ip_val, mac_str);
          }
          pthread_mutex_unlock(&pc_ip_check->timer_lock);
        }
      }
    } else if (strncmp(buf, "POLICY ", 7) == 0) {
      int start_h, end_h, interval_sec;

      if (sscanf(buf + 7, "%d %d %d", &start_h, &end_h, &interval_sec) == 3) {

        pthread_mutex_lock(&pc_ip_check->timer_lock);

        pc_ip_check->start_time = start_h;
        pc_ip_check->end_time = end_h;
        pc_ip_check->expire_interval = interval_sec;

        // [핵심] 자고 있는 만료 스레드 깨우기!
        // 만약 기존 주기가 1시간이라 스레드가 자고 있다면, 바뀐 정책을 당장
        // 확인하도록 알람시계(interval)에 시그널을 보내 강제로 눈을 뜨게
        // 만듭니다.
        pthread_cond_signal(&pc_ip_check->interval);
        pthread_mutex_unlock(&pc_ip_check->timer_lock);

        printf("->UDS 스레드: [정책 갱신 완료] 근무시간 %d시~%d시, 검사주기 "
               "%d초\n\n",
               start_h, end_h, interval_sec);
      }
    }

    close(clnt_fd);
  }

  close(serv_fd);
  return NULL;
}