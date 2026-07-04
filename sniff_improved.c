/*
 * sniff_improved.c
 *
 * 원본 sniff_improved.c(IP주소 + 프로토콜 종류만 출력)를 기반으로,
 * TCP 패킷일 경우 다음 정보를 추가로 출력하도록 확장한 버전.
 *
 *  - Ethernet Header : src MAC / dst MAC
 *  - IP Header       : src IP  / dst IP
 *  - TCP Header      : src Port / dst Port
 *  - Application Data(HTTP Message)
 *
 * UDP, ICMP 등 TCP가 아닌 패킷은 무시한다.
 *
 * 컴파일: gcc sniff_improved.c -o sniff_improved -lpcap
 * 실행:   sudo ./sniff_improved            (인터페이스 이름 자동 탐색)
 *         sudo ./sniff_improved enp0s3     (인터페이스 이름 직접 지정)
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <pcap.h>
#include <arpa/inet.h>
#include "myheader.h"

/* MAC 주소를 "xx:xx:xx:xx:xx:xx" 형태로 출력 */
void print_mac(const char *label, const u_char *mac)
{
    printf("%s: %02x:%02x:%02x:%02x:%02x:%02x\n",
           label,
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/* Application Layer 데이터(HTTP Message)를 출력.
 * 화면이 깨지지 않도록 출력 불가능한 바이너리 문자는 '.'으로 대체 */
void print_payload(const u_char *payload, int len)
{
    if (len <= 0) {
        printf("  (HTTP Message 없음 / Payload 없음)\n");
        return;
    }

    printf("=== HTTP Message (Payload Length: %d bytes) ===\n", len);
    for (int i = 0; i < len; i++) {
        unsigned char c = payload[i];
        if (c == '\r') continue;
        if (c == '\n' || (c >= 0x20 && c < 0x7f))
            putchar(c);
        else
            putchar('.');
    }
    printf("\n================================================\n");
}

void got_packet(u_char *args, const struct pcap_pkthdr *header,
                              const u_char *packet)
{
    struct ethheader *eth = (struct ethheader *)packet;

    if (ntohs(eth->ether_type) != 0x0800) {  // 0x0800 = IP
        return;
    }

    struct ipheader *ip = (struct ipheader *)
                          (packet + sizeof(struct ethheader));

    /* TCP가 아니면 무시 (UDP, ICMP 등은 skip) */
    if (ip->iph_protocol != IPPROTO_TCP) {
        return;
    }

    /* ------------------------------------------------------
     * 길이 정보 계산 (IP/TCP 헤더는 옵션에 따라 길이가 달라짐)
     * ip_header_len  = iph_ihl(4bit, word 단위) * 4
     * tcp_header_len = TH_OFF(tcp)(4bit, word 단위) * 4
     * ------------------------------------------------------ */
    int ip_header_len = ip->iph_ihl * 4;

    struct tcpheader *tcp = (struct tcpheader *)
                             ((u_char *)ip + ip_header_len);
    int tcp_header_len = TH_OFF(tcp) * 4;

    printf("\n=========== Captured TCP Packet ===========\n");

    /* Ethernet Header : src/dst MAC */
    print_mac(" Src MAC ", eth->ether_shost);
    print_mac(" Dst MAC ", eth->ether_dhost);

    /* IP Header : src/dst IP */
    printf(" Src IP  : %s\n", inet_ntoa(ip->iph_sourceip));
    printf(" Dst IP  : %s\n", inet_ntoa(ip->iph_destip));
    printf(" IP Header Length : %d bytes\n", ip_header_len);

    int ip_total_len = ntohs(ip->iph_len);   /* 네트워크 바이트오더 -> ntohs 필수 */
    printf(" IP Total Length  : %d bytes\n", ip_total_len);

    /* TCP Header : src/dst Port */
    printf(" Src Port : %d\n", ntohs(tcp->tcp_sport));
    printf(" Dst Port : %d\n", ntohs(tcp->tcp_dport));
    printf(" TCP Header Length : %d bytes\n", tcp_header_len);

    /* ------------------------------------------------------
     * Application Layer(HTTP Message) 위치 및 길이 계산
     * payload_len = IP 전체 길이 - IP 헤더 길이 - TCP 헤더 길이
     * ------------------------------------------------------ */
    const u_char *payload = (u_char *)tcp + tcp_header_len;
    int payload_len = ip_total_len - ip_header_len - tcp_header_len;

    /* 캡처된 실제 바이트 수(caplen)를 넘지 않도록 보정 */
    int captured_len = header->caplen -
                        (sizeof(struct ethheader) + ip_header_len + tcp_header_len);
    if (payload_len > captured_len)
        payload_len = captured_len;

    print_payload(payload, payload_len);
}

int main(int argc, char *argv[])
{
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    char filter_exp[] = "tcp";   /* TCP만 캡처 (UDP는 무시) */
    bpf_u_int32 net = 0, mask = 0;
    char *dev;

    /* 인터페이스 이름: 인자로 주면 그걸 사용, 아니면 자동 탐색 */
    if (argc >= 2) {
        dev = argv[1];
    } else {
        pcap_if_t *alldevs;
        if (pcap_findalldevs(&alldevs, errbuf) == -1 || alldevs == NULL) {
            fprintf(stderr, "인터페이스를 찾을 수 없습니다: %s\n", errbuf);
            exit(EXIT_FAILURE);
        }
        dev = strdup(alldevs->name);
        pcap_freealldevs(alldevs);
    }
    printf("사용 인터페이스: %s\n", dev);

    pcap_lookupnet(dev, &net, &mask, errbuf);

    // Step 1: Open live pcap session on NIC
    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "장치를 열 수 없습니다 %s: %s\n", dev, errbuf);
        exit(EXIT_FAILURE);
    }

    // Step 2: Compile filter_exp into BPF pseudo-code
    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        pcap_perror(handle, "Error:");
        exit(EXIT_FAILURE);
    }
    if (pcap_setfilter(handle, &fp) != 0) {
        pcap_perror(handle, "Error:");
        exit(EXIT_FAILURE);
    }

    printf("TCP 패킷 캡처를 시작합니다... (Ctrl+C로 종료)\n");

    // Step 3: Capture packets
    pcap_loop(handle, -1, got_packet, NULL);

    pcap_close(handle);   //Close the handle
    return 0;
}
