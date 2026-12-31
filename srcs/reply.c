#include "../ft_ping.h"

// data: what comes after the ICMP error header, len: its size.
static bool	is_my_packet(t_ping *info, uint8_t *data, size_t len) {
	struct iphdr	*ip = (struct iphdr *)data;
	struct icmphdr	*icmp;
	size_t			ip_hl;

	if (len < MIN_IP_HDR_LEN)
		return false;

	ip_hl = ip->ihl * 4;
	if (ip_hl < MIN_IP_HDR_LEN || len < ip_hl + ICMP_HDR_LEN)
		return false;

	icmp = (struct icmphdr *)(data + ip_hl);

	return (
			ip->protocol == IPPROTO_ICMP
			&& ip->daddr == info->target.sin_addr.s_addr
			&& icmp->type == ICMP_ECHO
			&& ntohs(icmp->un.echo.id) == info->ident
		);
}

static void	print_ip_dump(uint8_t *data) {
	struct iphdr	*ip = (struct iphdr *)data;
	struct icmphdr	*icmp = (struct icmphdr *)(data + ip->ihl * 4);
	char			src[INET_ADDRSTRLEN];
	char			dst[INET_ADDRSTRLEN];
	uint16_t		frag = ntohs(ip->frag_off);

	inet_ntop(AF_INET, &ip->saddr, src, sizeof(src));
	inet_ntop(AF_INET, &ip->daddr, dst, sizeof(dst));

	printf("IP Hdr Dump:\n ");
	for (size_t i = 0; i < sizeof(struct iphdr); i++)
		printf("%02x%s", data[i], i % 2 ? " " : "");
	printf("\n");

	printf("Vr HL TOS  Len   ID Flg  off TTL Pro  cks      Src\tDst\tData\n");
	printf(" %1x  %1x  %02x %04x %04x", ip->version, ip->ihl, ip->tos, ntohs(ip->tot_len), ntohs(ip->id));
	printf("   %1x %04x", frag >> 13, frag & 0x1fff);
	printf("  %02x  %02x %04x", ip->ttl, ip->protocol, ntohs(ip->check));
	printf(" %s  %s \n", src, dst);

	printf(
		"ICMP: type %u, code %u, size %u, id 0x%04x, seq 0x%04x\n",
		icmp->type, icmp->code, ntohs(ip->tot_len) - ip->ihl * 4,
		ntohs(icmp->un.echo.id), ntohs(icmp->un.echo.sequence)
	);
}

static void	print_unreach(uint8_t code) {
	switch (code) {
		case ICMP_NET_UNREACH:		printf("%s\n", MSG_NET_UNREACH); break;
		case ICMP_HOST_UNREACH:		printf("%s\n", MSG_HOST_UNREACH); break;
		case ICMP_PROT_UNREACH:		printf("%s\n", MSG_PROT_UNREACH); break;
		case ICMP_PORT_UNREACH:		printf("%s\n", MSG_PORT_UNREACH); break;
		case ICMP_FRAG_NEEDED:		printf("%s\n", MSG_FRAG_NEEDED); break;
		case ICMP_SR_FAILED:		printf("%s\n", MSG_SR_FAILED); break;
		case ICMP_NET_UNKNOWN:		printf("%s\n", MSG_NET_UNKNOWN); break;
		case ICMP_HOST_UNKNOWN:		printf("%s\n", MSG_HOST_UNKNOWN); break;
		case ICMP_HOST_ISOLATED:	printf("%s\n", MSG_HOST_ISOLATED); break;
		case ICMP_NET_ANO:			printf("%s\n", MSG_NET_ANO); break;
		case ICMP_HOST_ANO:			printf("%s\n", MSG_HOST_ANO); break;
		case ICMP_NET_UNR_TOS:		printf("%s\n", MSG_NET_UNR_TOS); break;
		case ICMP_HOST_UNR_TOS:		printf("%s\n", MSG_HOST_UNR_TOS); break;
		case ICMP_PKT_FILTERED:		printf("%s\n", MSG_PKT_FILTERED); break;
		case ICMP_PREC_VIOLATION:	printf("%s\n", MSG_PREC_VIOLATION); break;
		case ICMP_PREC_CUTOFF:		printf("%s\n", MSG_PREC_CUTOFF); break;
		default:					printf("Dest Unreachable, Unknown Code: %d\n", code);
	}
}

static void	find_error(uint8_t type, uint8_t code) {
	if (type == ICMP_DEST_UNREACH)
		print_unreach(code);
	else if (code == ICMP_EXC_TTL)
		printf("%s\n", MSG_EXC_TTL);
	else if (code == ICMP_EXC_FRAGTIME)
		printf("%s\n", MSG_EXC_FRAGTIME);
	else
		printf("Time exceeded, Unknown Code: %d\n", code);
}

void	parse_reply(t_ping *info, uint8_t *buff, size_t len) {

	struct iphdr	*ip = (struct iphdr *)buff;
	struct icmphdr	*icmp;
	struct timeval	sent;
	char			src[INET_ADDRSTRLEN] = "0.0.0.0";
	size_t			ip_hl = 0;
	size_t			icmp_len;
	double			elapsed;

	// Only read the ip header if it was fully received.
	if (len >= MIN_IP_HDR_LEN) {
		ip_hl = ip->ihl * 4;
		inet_ntop(AF_INET, &ip->saddr, src, sizeof(src));
	}

	if (ip_hl < MIN_IP_HDR_LEN || len < ip_hl + ICMP_HDR_LEN) {
		fprintf(stderr, "packet too short (%zu bytes) from %s\n", len, src);
		return ;
	}

	icmp = (struct icmphdr *)(buff + ip_hl);
	icmp_len = len - ip_hl;
	
	// handle icmp types : ICMP_DEST_UNREACH 3 and ICMP_TIME_EXCEEDED 11
	if (icmp->type == ICMP_DEST_UNREACH || icmp->type == ICMP_TIME_EXCEEDED) {
		if (is_my_packet(info, buff + ip_hl + ICMP_HDR_LEN, icmp_len - ICMP_HDR_LEN)) {
			printf("%zu bytes from %s: ", icmp_len, src);
			find_error(icmp->type, icmp->code);
			if (info->verbose)
				print_ip_dump(buff + ip_hl + ICMP_HDR_LEN);
		}
		return;
	}

	if (icmp->type != ICMP_ECHOREPLY || ntohs(icmp->un.echo.id) != info->ident)
		return ;

	if (checksum((uint8_t *)icmp, icmp_len) != 0)
		fprintf(stderr, "checksum mismatch from %s\n", src);

	info->received++;

	printf("%zu bytes from %s: icmp_seq=%u ttl=%u", icmp_len, src,
		ntohs(icmp->un.echo.sequence), ip->ttl);

	// Print the time only if the timestamp fits in the data.
	if (icmp_len >= ICMP_HDR_LEN + sizeof(sent)) {
		memcpy(&sent, buff + ip_hl + ICMP_HDR_LEN, sizeof(sent));
		elapsed = elapsed_ms(&sent);
		printf(" time=%.3f ms", elapsed);
		if (info->received == 1 || elapsed < info->rtt_min)
			info->rtt_min = elapsed;
		if (info->received == 1 || elapsed > info->rtt_max)
			info->rtt_max = elapsed;
		info->rtt_sum += elapsed;
		info->rtt_sum_sq += elapsed * elapsed;
	}
	printf("\n");
}

