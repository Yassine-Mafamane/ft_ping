#include "ft_ping.h"

void	cleanup(t_ping *info) {
	free(info->packet);
	info->packet = NULL;
	if (info->sock_fd >= 0)
		close(info->sock_fd);
	info->sock_fd = -1;
}

void	ft_error(t_err error, char *args[]) {

	args = args;

	switch (error) {
		case ERR_NO_DEST:
			fprintf(stderr, "ft_ping: usage error: Destination address required\n");
			break;
		case ERR_ALLOC:
			fprintf(stderr, "ft_ping: memory allocation failure\n");
			break;
		case ERR_SOCK:
			fprintf(stderr, "ft_ping: socket creation failure\n");
			break;
		case ERR_GETTIME:
			fprintf(stderr, "ft_ping: gettimeofday failure\n");
			break;
		case ERR_SENDTO:
			fprintf(stderr, "ft_ping: sending packet: %s\n", strerror(errno));
			break;
		case ERR_CHECKSUM_MISSMATCH:
			fprintf(stderr, "ft_ping: checksum mismatch\n");
		default:
			break;
	}

	// TODO : Clean ressources and use appropriate exit codes.
	exit(EXIT_FAILURE);
}

void	print_summary(t_ping *info) {
	size_t	lost = 0;

	// Duplicates can make received bigger than transmitted.
	if (info->received < info->transmitted)
		lost = info->transmitted - info->received;

	printf("--- %s ping statistics ---\n", info->hostname);
	printf("%zu packets transmitted, %zu packets received",
		info->transmitted, info->received);
	if (info->transmitted > 0)
		printf(", %zu%% packet loss", lost * 100 / info->transmitted);
	printf("\n");
}

int	main(int argc, char *argv[]) {
	if (argc != 2) {
		ft_error(ERR_NO_DEST, NULL);
	}

	t_ping	info;
	bzero(&info.target, sizeof(info.target));

	info.datalen = 56;
	info.seq = 0;
	info.ident = getpid() & 0xFFFF;
	info.transmitted = 0;
	info.received = 0;
	info.lost = 0;
	info.last.tv_sec = 0;
	info.last.tv_usec = 0;
	info.hostname = argv[1];

	get_addr(argv[1], &info.target);

	info.sock_fd = create_socket();

	info.packet = (uint8_t *) malloc(info.datalen + sizeof(struct icmphdr));
	if (info.packet == NULL)
		ft_error(ERR_ALLOC, NULL);
	bzero(info.packet, info.datalen + sizeof(struct icmphdr));

	inet_ntop(AF_INET, &info.target.sin_addr, info.target_ip, sizeof(info.target_ip));
	
	printf("FT_PING %s (%s): %ld data bytes\n", info.hostname, info.target_ip, info.datalen);

	build_icmp_packet(&info);


	setup_signal();
	ft_ping(&info);
	print_summary(&info);
	cleanup(&info);

	return 0;
}
