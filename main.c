#include "ft_ping.h"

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
	
	get_addr(argv[1], &info.target);

	info.sock_fd = create_socket();

	info.packet = (uint8_t *) malloc(info.datalen + sizeof(struct icmphdr));
	if (info.packet == NULL)
		ft_error(ERR_ALLOC, NULL);
	bzero(info.packet, info.datalen + sizeof(struct icmphdr));
	
	build_icmp_packet(&info);

	inet_ntop(AF_INET, &info.target.sin_addr, info.target_ip, sizeof(info.target_ip));

	printf("IP address: %s\n", info.target_ip);

	ft_ping(&info);

	close(info.sock_fd);
	free(info.packet);

	return 0;
}
