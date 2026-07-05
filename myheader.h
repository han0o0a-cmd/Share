#ifndef MYHEADER_H
#define MYHEADER_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pcap.h>
#include <arpa/inet.h>
#include <netinet/in.h>

struct ethheader {
    unsigned char ether_dhost[6];
    unsigned char ether_shost[6];
    unsigned short ether_type;
};

struct ipheader {
#if __BYTE_ORDER == __LITTLE_ENDIAN
    unsigned int iph_ihl:4;
    unsigned int iph_ver:4;
#else
    unsigned int iph_ver:4;
    unsigned int iph_ihl:4;
#endif
    unsigned char iph_tos;
    unsigned short iph_len;
    unsigned short iph_ident;
    unsigned short iph_flag_offset;
    unsigned char iph_ttl;
    unsigned char iph_protocol;
    unsigned short iph_chksum;
    struct in_addr iph_sourceip;
    struct in_addr iph_destip;
};

struct tcpheader {
    unsigned short th_sport;
    unsigned short th_dport;
    unsigned int th_seq;
    unsigned int th_ack;
#if __BYTE_ORDER == __LITTLE_ENDIAN
    unsigned char th_x2:4;
    unsigned char th_off:4;
#else
    unsigned char th_off:4;
    unsigned char th_x2:4;
#endif
    unsigned char th_flags;
    unsigned short th_win;
    unsigned short th_sum;
    unsigned short th_urp;
};

#endif


