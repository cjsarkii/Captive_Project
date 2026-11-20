#include "inject_action.h"

void send_redir_to_client(pcap_t *inject_handle, OriginPacketInfo *origin,
                          const u_char *packet, u_int token) {
  u_char inject_packet[1600];
  memset(inject_packet, 0, sizeof(inject_packet));

  int ip_hdr_len = (origin->i_hdr->ip_hl) * 4;
  int tcp_hdr_len = sizeof(struct tcphdr);
  int total_len = sizeof(struct ether_header) + ip_hdr_len + tcp_hdr_len;

  memcpy(inject_packet, packet, total_len);

  struct ether_header *in_e_hdr = (struct ether_header *)inject_packet;
  struct ip *in_i_hdr =
      (struct ip *)(inject_packet + sizeof(struct ether_header));
  struct tcphdr *in_t_hdr =
      (struct tcphdr *)(inject_packet + sizeof(struct ether_header) +
                        ip_hdr_len);
  in_t_hdr->th_off = 5;

  u_char *payload_start = inject_packet + total_len;

  char payload_content[512];
  memset(payload_content, 0, sizeof(payload_content));

  snprintf(payload_content, sizeof(payload_content),
           "HTTP/1.1 302 Found\r\n"
           "Location: http://192.168.3.243/?token=%u\r\n"
           "Content-Length: 0\r\n"
           "Connection: close\r\n"
           "\r\n",
           token);

  int payload_len = strlen(payload_content);

  memcpy(payload_start, payload_content, payload_len);

  // L2
  memcpy(in_e_hdr->ether_shost, origin->e_hdr->ether_dhost, ETHER_ADDR_LEN);
  memcpy(in_e_hdr->ether_dhost, origin->e_hdr->ether_shost, ETHER_ADDR_LEN);

  // L3
  in_i_hdr->ip_src = origin->i_hdr->ip_dst;
  in_i_hdr->ip_dst = origin->i_hdr->ip_src;
  in_i_hdr->ip_id = htons(rand() % 65535);

  // ip_hdr_len, tcp_hdr_len의 크기가 바뀌는 경우가 있을까?
  in_i_hdr->ip_len = htons(ip_hdr_len + tcp_hdr_len + payload_len);
  in_i_hdr->ip_sum = 0;

  // L4

  in_t_hdr->th_sport = origin->t_hdr->th_dport;
  in_t_hdr->th_dport = origin->t_hdr->th_sport;

  in_t_hdr->th_seq = origin->t_hdr->th_ack;
  in_t_hdr->th_ack = htonl(ntohl(origin->t_hdr->th_seq) + origin->data_size);
  in_t_hdr->th_sum = 0;
  in_t_hdr->th_flags = TH_ACK | TH_PUSH;

  Pseudo_header chksum;
  chksum.dest_address = in_i_hdr->ip_dst.s_addr;
  chksum.source_address = in_i_hdr->ip_src.s_addr;
  chksum.placeholder = 0;
  chksum.protocol = IPPROTO_TCP;
  chksum.tcp_length = htons(tcp_hdr_len + payload_len);

  int tcp_end_len = tcp_hdr_len + payload_len;

  char temp[1600];
  memset(temp, 0, sizeof(temp));
  memcpy(temp, &chksum, sizeof(Pseudo_header));
  memcpy(temp + sizeof(Pseudo_header), in_t_hdr, tcp_end_len);

  in_i_hdr->ip_sum = csum((u_short *)in_i_hdr, ip_hdr_len);
  in_t_hdr->th_sum = csum((u_short *)temp, sizeof(Pseudo_header) + tcp_end_len);

  if (pcap_inject(inject_handle, inject_packet, total_len + payload_len) ==
      -1) {
    origin->inject_flag = -1;
    printf("-> 인증포털 인젝션 실패\n");
  } else {
    origin->inject_flag = 1;
    origin->redir_payload_len = payload_len;
    origin->redir_hdrs_len = total_len;
    printf("-> 인증포털 인젝션 성공\n");
  }
}
void send_blocked_to_client(pcap_t *inject_handle, OriginPacketInfo *origin,
                            const u_char *packet, u_int token,
                            char *target_url) {
  u_char inject_packet[1600];
  memset(inject_packet, 0, sizeof(inject_packet));

  int ip_hdr_len = (origin->i_hdr->ip_hl) * 4;
  int tcp_hdr_len = sizeof(struct tcphdr);
  int total_len = sizeof(struct ether_header) + ip_hdr_len + tcp_hdr_len;

  memcpy(inject_packet, packet, total_len);

  struct ether_header *in_e_hdr = (struct ether_header *)inject_packet;
  struct ip *in_i_hdr =
      (struct ip *)(inject_packet + sizeof(struct ether_header));
  struct tcphdr *in_t_hdr =
      (struct tcphdr *)(inject_packet + sizeof(struct ether_header) +
                        ip_hdr_len);
  in_t_hdr->th_off = 5;

  char *src_ip_str = inet_ntoa(origin->i_hdr->ip_src);
  u_char *payload_start = inject_packet + total_len;

  char payload_content[512];
  memset(payload_content, 0, sizeof(payload_content));

  snprintf(payload_content, sizeof(payload_content),
           "HTTP/1.1 302 Found\r\n"
           "Location: http://192.168.3.243/blocked?url=%s&ip=%s&token=%u\r\n"
           "Content-Length: 0\r\n"
           "Connection: close\r\n"
           "\r\n",
           target_url, src_ip_str, token);

  int payload_len = strlen(payload_content);
  memcpy(payload_start, payload_content, payload_len);

  // L2
  memcpy(in_e_hdr->ether_shost, origin->e_hdr->ether_dhost, ETHER_ADDR_LEN);
  memcpy(in_e_hdr->ether_dhost, origin->e_hdr->ether_shost, ETHER_ADDR_LEN);

  // L3
  in_i_hdr->ip_src = origin->i_hdr->ip_dst;
  in_i_hdr->ip_dst = origin->i_hdr->ip_src;
  in_i_hdr->ip_id = htons(rand() % 65535);

  // ip_hdr_len, tcp_hdr_len의 크기가 바뀌는 경우가 있을까?
  in_i_hdr->ip_len = htons(ip_hdr_len + tcp_hdr_len + payload_len);
  in_i_hdr->ip_sum = 0;

  // L4

  in_t_hdr->th_sport = origin->t_hdr->th_dport;
  in_t_hdr->th_dport = origin->t_hdr->th_sport;

  in_t_hdr->th_seq = origin->t_hdr->th_ack;
  in_t_hdr->th_ack = htonl(ntohl(origin->t_hdr->th_seq) + origin->data_size);
  in_t_hdr->th_sum = 0;
  in_t_hdr->th_flags = TH_ACK | TH_PUSH;

  Pseudo_header chksum;
  chksum.dest_address = in_i_hdr->ip_dst.s_addr;
  chksum.source_address = in_i_hdr->ip_src.s_addr;
  chksum.placeholder = 0;
  chksum.protocol = IPPROTO_TCP;
  chksum.tcp_length = htons(tcp_hdr_len + payload_len);

  int tcp_end_len = tcp_hdr_len + payload_len;

  char temp[1600];
  memset(temp, 0, sizeof(temp));
  memcpy(temp, &chksum, sizeof(Pseudo_header));
  memcpy(temp + sizeof(Pseudo_header), in_t_hdr, tcp_end_len);

  in_i_hdr->ip_sum = csum((u_short *)in_i_hdr, ip_hdr_len);
  in_t_hdr->th_sum = csum((u_short *)temp, sizeof(Pseudo_header) + tcp_end_len);

  if (pcap_inject(inject_handle, inject_packet, total_len + payload_len) ==
      -1) {
    origin->inject_flag = -1;
    printf("-> 차단사이트 패킷 인젝션 실패\n");
  } else {
    origin->inject_flag = 1;
    origin->redir_payload_len = payload_len;
    origin->redir_hdrs_len = total_len;
    printf("-> 차단사이트 패킷 인젝션 성공\n");
  }
}
void send_ban_page(pcap_t *inject_handle, OriginPacketInfo *origin,
                   const u_char *packet, u_int token, const char *reason) {
  u_char inject_packet[1600];
  memset(inject_packet, 0, sizeof(inject_packet));

  int ip_hdr_len = (origin->i_hdr->ip_hl) * 4;
  int tcp_hdr_len = sizeof(struct tcphdr);
  int total_len = sizeof(struct ether_header) + ip_hdr_len + tcp_hdr_len;

  memcpy(inject_packet, packet, total_len);

  struct ether_header *in_e_hdr = (struct ether_header *)inject_packet;
  struct ip *in_i_hdr =
      (struct ip *)(inject_packet + sizeof(struct ether_header));
  struct tcphdr *in_t_hdr =
      (struct tcphdr *)(inject_packet + sizeof(struct ether_header) +
                        ip_hdr_len);
  in_t_hdr->th_off = 5;

  u_char *payload_start = inject_packet + total_len;
  char payload_content[512];
  memset(payload_content, 0, sizeof(payload_content));

  // Location을 /ban 으로 지정하고 reason과 token을 쿼리스트링으로 보냅니다.
  snprintf(payload_content, sizeof(payload_content),
           "HTTP/1.1 302 Found\r\n"
           "Location: http://192.168.3.243/ban?reason=%s&token=%u\r\n"
           "Content-Length: 0\r\n"
           "Connection: close\r\n"
           "\r\n",
           reason, token);

  int payload_len = strlen(payload_content);

  memcpy(payload_start, payload_content, payload_len);

  // L2
  memcpy(in_e_hdr->ether_shost, origin->e_hdr->ether_dhost, ETHER_ADDR_LEN);
  memcpy(in_e_hdr->ether_dhost, origin->e_hdr->ether_shost, ETHER_ADDR_LEN);

  // L3
  in_i_hdr->ip_src = origin->i_hdr->ip_dst;
  in_i_hdr->ip_dst = origin->i_hdr->ip_src;
  in_i_hdr->ip_id = htons(rand() % 65535);
  in_i_hdr->ip_len = htons(ip_hdr_len + tcp_hdr_len + payload_len);
  in_i_hdr->ip_sum = 0;

  // L4
  in_t_hdr->th_sport = origin->t_hdr->th_dport;
  in_t_hdr->th_dport = origin->t_hdr->th_sport;
  in_t_hdr->th_seq = origin->t_hdr->th_ack;
  in_t_hdr->th_ack = htonl(ntohl(origin->t_hdr->th_seq) + origin->data_size);
  in_t_hdr->th_sum = 0;
  in_t_hdr->th_flags = TH_ACK | TH_PUSH;

  Pseudo_header chksum;
  chksum.dest_address = in_i_hdr->ip_dst.s_addr;
  chksum.source_address = in_i_hdr->ip_src.s_addr;
  chksum.placeholder = 0;
  chksum.protocol = IPPROTO_TCP;
  chksum.tcp_length = htons(tcp_hdr_len + payload_len);

  int tcp_end_len = tcp_hdr_len + payload_len;
  char temp[1600];
  memset(temp, 0, sizeof(temp));
  memcpy(temp, &chksum, sizeof(Pseudo_header));
  memcpy(temp + sizeof(Pseudo_header), in_t_hdr, tcp_end_len);

  in_i_hdr->ip_sum = csum((u_short *)in_i_hdr, ip_hdr_len);
  in_t_hdr->th_sum = csum((u_short *)temp, sizeof(Pseudo_header) + tcp_end_len);

  if (pcap_inject(inject_handle, inject_packet, total_len + payload_len) ==
      -1) {
    origin->inject_flag = -1;
    printf("-> PC밴 패킷 인젝션 실패\n");
  } else {
    origin->inject_flag = 1;
    origin->redir_payload_len = payload_len;
    origin->redir_hdrs_len = total_len;
    printf("-> PC밴 패킷 인젝션 성공\n");
  }
}

void send_rst_to_server(pcap_t *inject_handle, OriginPacketInfo *origin,
                        const u_char *packet) {
  u_char reset_packet[1600];
  memset(reset_packet, 0, sizeof(reset_packet));

  int ip_hdr_len = (origin->i_hdr->ip_hl) * 4; // 20바이트
  int tcp_hdr_len = sizeof(struct tcphdr);     // 20바이트
  int total_hdr_len =
      sizeof(struct ether_header) + ip_hdr_len + tcp_hdr_len; // 54바이트

  memcpy(reset_packet, packet, total_hdr_len);

  struct ip *re_i_hdr =
      (struct ip *)(reset_packet + sizeof(struct ether_header));
  struct tcphdr *re_t_hdr =
      (struct tcphdr *)(reset_packet + sizeof(struct ether_header) +
                        ip_hdr_len);

  re_t_hdr->th_off = 5;
  re_i_hdr->ip_len = htons(ip_hdr_len + tcp_hdr_len);
  re_i_hdr->ip_id = htons(rand() % 65535);

  re_t_hdr->th_flags = TH_ACK | TH_RST;
  re_t_hdr->th_seq = htonl(ntohl(origin->t_hdr->th_seq) + origin->data_size);

  re_i_hdr->ip_sum = 0;
  re_t_hdr->th_sum = 0;

  Pseudo_header chksum;
  chksum.dest_address = re_i_hdr->ip_dst.s_addr;
  chksum.source_address = re_i_hdr->ip_src.s_addr;
  chksum.placeholder = 0;
  chksum.protocol = IPPROTO_TCP;
  chksum.tcp_length = htons(tcp_hdr_len);

  char temp[1600];
  memset(temp, 0, sizeof(temp));

  memcpy(temp, &chksum, sizeof(Pseudo_header));
  memcpy(temp + sizeof(Pseudo_header), re_t_hdr, tcp_hdr_len);

  re_i_hdr->ip_sum = csum((u_short *)re_i_hdr, ip_hdr_len);
  re_t_hdr->th_sum = csum((u_short *)temp, sizeof(Pseudo_header) + tcp_hdr_len);

  if (pcap_inject(inject_handle, reset_packet, total_hdr_len + 6) == -1)
    printf("(To Server) RST패킷 인젝션 실패\n");
  else
    printf("(To Server) RST패킷 인젝션 성공\n");
}
void send_doubt_to_client(pcap_t *inject_handle, OriginPacketInfo *origin,
                          const u_char *packet, u_int token, char *target_url) {
  u_char inject_packet[1600];
  memset(inject_packet, 0, sizeof(inject_packet));

  int ip_hdr_len = (origin->i_hdr->ip_hl) * 4;
  int tcp_hdr_len = sizeof(struct tcphdr);
  int total_len = sizeof(struct ether_header) + ip_hdr_len + tcp_hdr_len;

  memcpy(inject_packet, packet, total_len);

  struct ether_header *in_e_hdr = (struct ether_header *)inject_packet;
  struct ip *in_i_hdr =
      (struct ip *)(inject_packet + sizeof(struct ether_header));
  struct tcphdr *in_t_hdr =
      (struct tcphdr *)(inject_packet + sizeof(struct ether_header) +
                        ip_hdr_len);
  in_t_hdr->th_off = 5;
  u_char *payload_start = inject_packet + total_len;
  char *src_ip_str = inet_ntoa(origin->i_hdr->ip_src);
  char payload_content[512];
  memset(payload_content, 0, sizeof(payload_content));

  snprintf(payload_content, sizeof(payload_content),
           "HTTP/1.1 302 Found\r\n"
           "Location: http://192.168.3.243/doubt?url=%s&ip=%s&token=%u\r\n"
           "Content-Length: 0\r\n"
           "Connection: close\r\n"
           "\r\n",
           target_url, src_ip_str, token);

  int payload_len = strlen(payload_content);

  memcpy(payload_start, payload_content, payload_len);

  // L2
  memcpy(in_e_hdr->ether_shost, origin->e_hdr->ether_dhost, ETHER_ADDR_LEN);
  memcpy(in_e_hdr->ether_dhost, origin->e_hdr->ether_shost, ETHER_ADDR_LEN);

  // L3
  in_i_hdr->ip_src = origin->i_hdr->ip_dst;
  in_i_hdr->ip_dst = origin->i_hdr->ip_src;
  in_i_hdr->ip_id = htons(rand() % 65535);
  in_i_hdr->ip_len = htons(ip_hdr_len + tcp_hdr_len + payload_len);
  in_i_hdr->ip_sum = 0;

  // L4
  in_t_hdr->th_sport = origin->t_hdr->th_dport;
  in_t_hdr->th_dport = origin->t_hdr->th_sport;
  in_t_hdr->th_seq = origin->t_hdr->th_ack;
  in_t_hdr->th_ack = htonl(ntohl(origin->t_hdr->th_seq) + origin->data_size);
  in_t_hdr->th_sum = 0;
  in_t_hdr->th_flags = TH_ACK | TH_PUSH;

  Pseudo_header chksum;
  chksum.dest_address = in_i_hdr->ip_dst.s_addr;
  chksum.source_address = in_i_hdr->ip_src.s_addr;
  chksum.placeholder = 0;
  chksum.protocol = IPPROTO_TCP;
  chksum.tcp_length = htons(tcp_hdr_len + payload_len);

  int tcp_end_len = tcp_hdr_len + payload_len;
  char temp[1600];
  memset(temp, 0, sizeof(temp));
  memcpy(temp, &chksum, sizeof(Pseudo_header));
  memcpy(temp + sizeof(Pseudo_header), in_t_hdr, tcp_end_len);

  in_i_hdr->ip_sum = csum((u_short *)in_i_hdr, ip_hdr_len);
  in_t_hdr->th_sum = csum((u_short *)temp, sizeof(Pseudo_header) + tcp_end_len);

  if (pcap_inject(inject_handle, inject_packet, total_len + payload_len) ==
      -1) {
    origin->inject_flag = -1;
    printf("-> 의심사이트 패킷 인젝션 실패\n");
  } else {
    origin->inject_flag = 1;
    origin->redir_payload_len = payload_len;
    origin->redir_hdrs_len = total_len;
    printf("-> 의심사이트 패킷 인젝션 성공\n");
  }
}
void send_analyzing_page(pcap_t *inject_handle, OriginPacketInfo *origin,
                         const u_char *packet, u_int token,
                         const char *target_url) {
  u_char inject_packet[1600];
  memset(inject_packet, 0, sizeof(inject_packet));

  int ip_hdr_len = (origin->i_hdr->ip_hl) * 4;
  int tcp_hdr_len = sizeof(struct tcphdr);
  int total_len = sizeof(struct ether_header) + ip_hdr_len + tcp_hdr_len;

  memcpy(inject_packet, packet, total_len);

  struct ether_header *in_e_hdr = (struct ether_header *)inject_packet;
  struct ip *in_i_hdr =
      (struct ip *)(inject_packet + sizeof(struct ether_header));
  struct tcphdr *in_t_hdr =
      (struct tcphdr *)(inject_packet + sizeof(struct ether_header) +
                        ip_hdr_len);
  in_t_hdr->th_off = 5;

  u_char *payload_start = inject_packet + total_len;
  char payload_content[512];
  memset(payload_content, 0, sizeof(payload_content));

  snprintf(payload_content, sizeof(payload_content),
           "HTTP/1.1 302 Found\r\n"
           "Location: http://192.168.3.243/analyzing?url=http://%s&token=%u\r\n"
           "Content-Length: 0\r\n"
           "Connection: close\r\n"
           "\r\n",
           target_url, token);

  int payload_len = strlen(payload_content);

  memcpy(payload_start, payload_content, payload_len);

  // L2
  memcpy(in_e_hdr->ether_shost, origin->e_hdr->ether_dhost, ETHER_ADDR_LEN);
  memcpy(in_e_hdr->ether_dhost, origin->e_hdr->ether_shost, ETHER_ADDR_LEN);

  // L3
  in_i_hdr->ip_src = origin->i_hdr->ip_dst;
  in_i_hdr->ip_dst = origin->i_hdr->ip_src;
  in_i_hdr->ip_id = htons(rand() % 65535);
  in_i_hdr->ip_len = htons(ip_hdr_len + tcp_hdr_len + payload_len);
  in_i_hdr->ip_sum = 0;

  // L4
  in_t_hdr->th_sport = origin->t_hdr->th_dport;
  in_t_hdr->th_dport = origin->t_hdr->th_sport;
  in_t_hdr->th_seq = origin->t_hdr->th_ack;
  in_t_hdr->th_ack = htonl(ntohl(origin->t_hdr->th_seq) + origin->data_size);
  in_t_hdr->th_sum = 0;
  in_t_hdr->th_flags = TH_ACK | TH_PUSH;

  Pseudo_header chksum;
  chksum.dest_address = in_i_hdr->ip_dst.s_addr;
  chksum.source_address = in_i_hdr->ip_src.s_addr;
  chksum.placeholder = 0;
  chksum.protocol = IPPROTO_TCP;
  chksum.tcp_length = htons(tcp_hdr_len + payload_len);

  int tcp_end_len = tcp_hdr_len + payload_len;
  char temp[1600];
  memset(temp, 0, sizeof(temp));
  memcpy(temp, &chksum, sizeof(Pseudo_header));
  memcpy(temp + sizeof(Pseudo_header), in_t_hdr, tcp_end_len);

  in_i_hdr->ip_sum = csum((u_short *)in_i_hdr, ip_hdr_len);
  in_t_hdr->th_sum = csum((u_short *)temp, sizeof(Pseudo_header) + tcp_end_len);

  if (pcap_inject(inject_handle, inject_packet, total_len + payload_len) ==
      -1) {
    origin->inject_flag = -1;
    printf("-> AI분석 패킷 인젝션 실패\n");
  } else {
    origin->inject_flag = 1;
    origin->redir_payload_len = payload_len;
    origin->redir_hdrs_len = total_len;
    printf("-> AI분석 패킷 인젝션 성공\n");
  }
}