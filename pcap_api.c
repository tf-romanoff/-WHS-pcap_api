#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <arpa/inet.h>
#include "myheader.h" //myheader.h 파일


void got_packet(unsigned char *args, const struct pcap_pkthdr *header, const unsigned char *packet)
{
    struct ethheader *eth = (struct ethheader *)packet;

    if(ntohs(eth->ether_type) == 0x0800) {
        struct ipheader *ip = (struct ipheader *)(packet + sizeof(struct ethheader));

        if (ip->iph_protocol == 6) {
            int ip_header_len = ip->iph_ihl * 4;
            struct tcpheader *tcp = (struct tcpheader *)(packet + sizeof(struct ethheader) + ip_header_len);

            int tcp_header_len = TH_OFF(tcp) * 4;
            int total_header_len = sizeof(struct ethheader) + ip_header_len + tcp_header_len;
            int data_len = header->caplen - total_header_len;

            printf("From: %s -> To: %s\n", inet_ntoa(ip->iph_sourceip), inet_ntoa(ip->iph_destip));
            printf("Src Port: %d -> Dst Port: %d\n", ntohs(tcp->tcp_sport), ntohs(tcp->tcp_dport));

            if(data_len > 0) {
                printf("Http data (length %d): \n", data_len);
                printf("%.*s\n", data_len, packet + total_header_len);
            }
        }
    }
}

int main()
{
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    char filter_exp[] = "tcp";
    bpf_u_int32 net = 0;

    handle = pcap_open_live("wlp61s0", BUFSIZ, 1, 1000, errbuf);
    if(handle == NULL) {
        fprintf(stderr, "Could not open device: %s\n", errbuf);
        return 2;
    }

    pcap_compile(handle, &fp, filter_exp, 0, net);
    if (pcap_setfilter(handle, &fp) != 0) {
        pcap_perror(handle, "Filter Error:");
        exit(EXIT_FAILURE);
    }
    printf("Sniffing started!");
    pcap_loop(handle, -1, got_packet, NULL);

    pcap_close(handle);
    return 0;
}