#include "ft_ping.h"

volatile sig_atomic_t	g_stop = 0;

static void	handle_sigint(int sig) {
	(void)sig;
	g_stop = 1;
}

void	setup_signal() {
	struct sigaction	sa;

	bzero(&sa, sizeof(sa));
	sa.sa_handler = handle_sigint;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGINT, &sa, NULL);
}

uint16_t	checksum(uint8_t *buffer, size_t len) {
	uint32_t	sum = 0;

	while (len > 0) {
		uint16_t pair = 0;

		// doing the following forces the first byte to be the higher one.
		// As a result i need to store the checksum in network order.
		// As an alternative i could read the pairs with an uint16_t buffer and let the machine decide.
		pair += 256 * *buffer++;
		if (len > 1)
			pair += *buffer++;

		sum += pair;

		while (sum >> 16)
			sum = (sum & 0xFFFF) + (sum >> 16);
		
		len -= len > 1 ? 2 : 1;
	}

	return ~sum;
}

void	refresh_checksum(t_ping *info) {
	// Clear the checksum field.
	bzero(info->packet + 2, 2);

	uint16_t	sum = htons(checksum(info->packet, info->datalen + sizeof(struct icmphdr)));
	memcpy(info->packet + 2, &sum, sizeof(sum));
}

void	refresh_timestamp(t_ping *info) {
	if (!info->has_timestamp)
		return;

	struct timeval	start_time;

	if (gettimeofday(&start_time, NULL))
			ft_error(ERR_GETTIME, NULL);	
	memcpy(info->packet + sizeof(struct icmphdr), &start_time, sizeof(struct timeval));
}

void	build_icmp_packet(t_ping *info) {
	struct icmphdr	hdr;

	bzero(&hdr, sizeof(hdr));

	hdr.type = ICMP_ECHO;
	hdr.code = 0;
	hdr.un.echo.id = htons(info->ident);
	hdr.un.echo.sequence = htons(info->seq);

	memcpy(info->packet, &hdr, sizeof(hdr));

	size_t	offset = sizeof(struct icmphdr);
	size_t	end = sizeof(struct icmphdr) + info->datalen;

	// Timestamp first, if it fits.
	info->has_timestamp = info->datalen >= sizeof(struct timeval);
	if (info->has_timestamp)
		offset += sizeof(struct timeval);

	// Fill the rest of data with the pattern.
	size_t	i = 0;

	while (offset < end)
		info->packet[offset++] = PING_PATTERN[i++ % PING_PATTERN_LEN];
}

int	create_socket(int ttl) {
	int fd;

	fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (fd < 0) {
		if (errno == EPERM)
			ft_error(ERR_PRIV, NULL);
		else
			ft_error(ERR_SOCK, NULL);	
	}

	if (ttl != 0 && setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)) < 0)
		ft_error(ERR_SOCKOPT, NULL);
	return fd;
}

double	elapsed_ms(struct timeval *last_send)
{
	if (!last_send->tv_sec)
		return 1000;

	struct timeval	now;

	gettimeofday(&now, NULL);

	return (now.tv_sec - last_send->tv_sec) * 1000.0 + (now.tv_usec - last_send->tv_usec) / 1000.0;
}

// data: what comes after the ICMP error header, len: its size.
bool	is_my_packet(t_ping *info, uint8_t *data, size_t len) {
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

void	print_ip_dump(uint8_t *data) {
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

void	print_unreach(uint8_t code) {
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

void	find_error(uint8_t type, uint8_t code) {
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

void	send_packet(t_ping * info) {
	uint16_t	net_seq;

	net_seq = htons(info->seq);
	memcpy(info->packet + 6, &net_seq, sizeof(net_seq));
	refresh_timestamp(info);
	refresh_checksum(info);
	if (sendto(info->sock_fd, info->packet, sizeof(struct icmphdr) + info->datalen, 0, (struct sockaddr *)&info->target, sizeof(info->target)) != -1) {
		gettimeofday(&info->last_send, NULL);
		info->seq++;
		info->transmitted++;
	} else 
		ft_error(ERR_SENDTO, NULL);
}

void	ft_ping(t_ping *info) {

	struct pollfd	pfd;
	int				ready;
	int				wait_time = 0;
	uint8_t			buff[RECV_BUFF_SIZE];
	struct timeval	start;

	gettimeofday(&start, NULL);

	bzero(&pfd, sizeof(pfd));

	pfd.fd = info->sock_fd;
	pfd.events = POLLIN; // A raw socket is almost always writable, so only watch for POLLIN.

	for (int i = 0; i <= info->preload_n && !g_stop; i++)
		send_packet(info);

	while (!g_stop) {
		wait_time = 1000 - (int)elapsed_ms(&(info->last_send));
		wait_time = wait_time < 0 ? 0 : wait_time;
		if (!wait_time) {
			send_packet(info);
			wait_time = 1000;
		}

		if (info->timeout != 0 && elapsed_ms(&start) >= info->timeout * 1000.0)
			break;

		ready = poll(&pfd, 1, wait_time);
		if (ready == 1 && (pfd.revents & POLLIN)){
			int rcvd = recvfrom(info->sock_fd, buff, RECV_BUFF_SIZE, 0, NULL, NULL);
			if (rcvd == -1)
				continue;
			parse_reply(info, buff, rcvd);			
		}
	}
}

void	get_addr(char *name, struct sockaddr_in *addr) {
	struct addrinfo	hints;
	struct addrinfo	*result;
	int				s;

	bzero(&hints, sizeof(hints));

	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_RAW;
	hints.ai_protocol = IPPROTO_ICMP;

	s = getaddrinfo(name, NULL, &hints, &result);
	if (s != 0)
		ft_error(ERR_DEST_UNKNOWN, NULL);

	*addr = *((struct sockaddr_in *)result->ai_addr);

	freeaddrinfo(result);
}