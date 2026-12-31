#include "../ft_ping.h"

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

static void	refresh_checksum(t_ping *info) {
	// Clear the checksum field.
	bzero(info->packet + 2, 2);

	uint16_t	sum = htons(checksum(info->packet, info->datalen + sizeof(struct icmphdr)));
	memcpy(info->packet + 2, &sum, sizeof(sum));
}

static void	refresh_timestamp(t_ping *info) {
	if (!info->has_timestamp)
		return;

	struct timeval	start_time;

	if (gettimeofday(&start_time, NULL))
			ft_error(ERR_GETTIME);	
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
		ft_error(ERR_SENDTO);
}
