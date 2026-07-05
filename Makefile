all:
	gcc -o pcap_hw pcap_hw.c -lpcap

clean:
	rm -f pcap_hw
