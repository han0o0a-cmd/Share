#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <arpa/inet.h>
#include <netinet/ip.h>

#include "myheader.h"

void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet);

int main()
{
    char *dev;
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;

    dev = pcap_lookupdev(errbuf);

    if (dev == NULL)
    {
        printf("Device Error: %s\n", errbuf);
        return -1;
    }

    printf("Device: %s\n", dev);

    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);

    if (handle == NULL)
    {
        printf("Open Error: %s\n", errbuf);
        return -1;
    }

    pcap_loop(handle, 0, packet_handler, NULL);

    pcap_close(handle);

    return 0;
}

void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet)
{
    struct ethheader *eth = (struct ethheader *)packet;

    if (ntohs(eth->ether_type) != 0x0800)
        return;

    struct ipheader *ip =
        (struct ipheader *)(packet + sizeof(struct ethheader));

    if (ip->iph_protocol != IPPROTO_TCP)
        return;

    int ip_header_len = ip->iph_ihl * 4;

    struct tcpheader *tcp =
        (struct tcpheader *)(packet + sizeof(struct ethheader) + ip_header_len);

    int tcp_header_len = tcp->th_off * 4;

    int total_header_len =
        sizeof(struct ethheader) + ip_header_len + tcp_header_len;

    const u_char *payload = packet + total_header_len;

    int payload_len = header->caplen - total_header_len;

    printf("\n========== 패킷 캡쳐 ==========\n");

    printf("[Ethernet]\n");
    printf("Source MAC      : %02x:%02x:%02x:%02x:%02x:%02x\n",
           eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
           eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);

    printf("Destination MAC : %02x:%02x:%02x:%02x:%02x:%02x\n",
           eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
           eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5]);

    printf("\n[IP]\n");
    printf("Source IP       : %s\n", inet_ntoa(ip->iph_sourceip));
    printf("Destination IP  : %s\n", inet_ntoa(ip->iph_destip));

    printf("\n[TCP]\n");
    printf("Source Port     : %d\n", ntohs(tcp->th_sport));
    printf("Destination Port: %d\n", ntohs(tcp->th_dport));

    printf("\n[HTTP]\n");

    if (payload_len > 0)
    {
        for (int i = 0; i < payload_len; i++)
        {
            if ((payload[i] >= 32 && payload[i] <= 126) ||
                payload[i] == '\n' ||
                payload[i] == '\r')
            {
                printf("%c", payload[i]);
            }
        }
        printf("\n");
    }
    else
    {
        printf("No HTTP Data\n");
    }

    printf("================================\n");
}
