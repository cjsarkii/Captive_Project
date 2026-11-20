#include "auth_session.h"
#include "ipc_uds.h"

void *expire_thread(void *arg) {
  Authorized_PC *chkinfo = (Authorized_PC *)arg;

  int current_interval = 0;
  int expired_ip[254] = {0};
  int expire_count = 0;

  printf("PC인증 초기화 검사 스레드 시작 (동적 정책 적용 대기)\n");

  while (1) {
    time_t current_time = time(NULL);

    pthread_mutex_lock(&chkinfo->timer_lock);

    int start_h = chkinfo->start_time;
    int end_h = chkinfo->end_time;
    current_interval = chkinfo->expire_interval;

    struct tm *timeinfo = localtime(&current_time);
    int current_hour = timeinfo->tm_hour;

    if (current_hour < start_h || current_hour >= end_h) {
      for (int i = 1; i < 254; i++) {
        if (chkinfo->authorized_ip[i].is_active == 1) {
          if (current_time - chkinfo->authorized_ip[i].last_active_time >=
              current_interval) {
            chkinfo->authorized_ip[i].is_active = 0;
            memset(chkinfo->authorized_ip[i].mac_addr, 0, ETHER_ADDR_LEN);
            expired_ip[expire_count++] = i;
          }
        }
      }
    }

    pthread_mutex_unlock(&chkinfo->timer_lock);

    // 백엔드로 인증해제 PC정보 전달
    for (int i = 0; i < expire_count; i++) {
      send_expire_to_backend(expired_ip[i]);
      printf("미사용 pc 인증 초기화 -> 192.168.2.%d\n", expired_ip[i]);
    }

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += current_interval;

    pthread_mutex_lock(&chkinfo->timer_lock);
    pthread_cond_timedwait(&chkinfo->interval, &chkinfo->timer_lock, &ts);
    pthread_mutex_unlock(&chkinfo->timer_lock);

    expire_count = 0;
  }
  return NULL; // 스레드 종료 시 반환값 (경고 방지)
}

void send_expire_to_backend(int pc_ip) {
  int send_fd;
  struct sockaddr_un send_expire_ip;
  char ip_info[16] = {0};

  if (strlen(EXPIRE_IP_SOCK_PATH) > sizeof(send_expire_ip.sun_path) - 1) {
    fprintf(stderr,
            "UDS 스레드 에러: 파일 경로 설정을 다시 하세요. (경로지정 최대 "
            "글자 수: [%ld])\n",
            sizeof(send_expire_ip) - 1);
    return;
  }

  send_fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (send_fd == -1) {
    perror("IP테이블 삭제 정보 전송 소켓 생성 실패");
    return;
  }

  memset(&send_expire_ip, 0, sizeof(send_expire_ip));
  send_expire_ip.sun_family = AF_UNIX;
  strncpy(send_expire_ip.sun_path, EXPIRE_IP_SOCK_PATH,
          sizeof(send_expire_ip.sun_path) - 1);

  if (connect(send_fd, (struct sockaddr *)&send_expire_ip,
              sizeof(send_expire_ip)) == -1) {
    perror("파이썬 백엔드 삭제IP 전송 소켓 연결 실패");
    close(send_fd);
    return;
  }

  snprintf(ip_info, sizeof(ip_info), "%u\n", pc_ip);
  if (write(send_fd, ip_info, strlen(ip_info)) == -1)
    perror("삭제IP 데이터 전송 실패");
  else
    printf("삭제IP 데이터 전송 성공: 192.168.2.%d\n", pc_ip);

  close(send_fd);
  return;
}