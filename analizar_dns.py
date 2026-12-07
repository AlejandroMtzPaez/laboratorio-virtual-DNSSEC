from scapy.all import rdpcap, DNS

pkts = rdpcap("trazaLocal.pcap")
tipos = {1: "A", 2: "NS", 6: "SOA", 28: "AAAA"}
mostrados = []

for p in pkts:
    if p.haslayer(DNS) and p[DNS].qr == 1:
        for rr in p[DNS].an:
            dom = rr.rrname.decode()
            t = tipos.get(rr.type, str(rr.type))
            ttl = rr.ttl

            if rr.type == 6:
                data = f"MNAME: {rr.mname.decode()}, RNAME: {rr.rname.decode()}, Serial: {rr.serial}, Refresh: {rr.refresh}, Retry: {rr.retry}, Expire: {rr.expire}, Min: {rr.minimum}"
            elif isinstance(rr.rdata, bytes):
                data = rr.rdata.decode()
            else:
                data = str(rr.rdata)

            registro = (dom, t, ttl, data)
            if registro not in mostrados:
                mostrados.append(registro)
                print(f"[{t}] {dom} | TTL: {ttl} | {data}")
