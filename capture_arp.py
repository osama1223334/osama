from scapy.all import sniff, ARP
import csv, time, os, sys


LOG_FILE = "data/arp_log.csv"

IFACE = sys.argv[1] if len(sys.argv) > 1 else None


if not os.path.exists(LOG_FILE):
	with open(LOG_FILE, "w", newline="") as f:
		writer = csv.writer(f)
		writer.writerow(["timestamp", "op","src_ip","src_mac","dst_ip","dst_mac"])
def handle_packet(pkt):
	if ARP in pkt:
		arp = pkt[ARP]
		row = [time.time(), arp.op,arp.psrc, arp.hwsrc, arp.pdst, arp.hwdst]
		print(row)
		with open(LOG_FILE, "a" , newline="") as f:
			csv.writer(f).writerow(row)
print(f"Starting ARP capture on {IFACE or 'default'}... Press Ctrl+C to stop.")
sniff(iface=IFACE , filter="arp" , prn=handle_packet, store=0)
