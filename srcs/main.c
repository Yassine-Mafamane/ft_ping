#include "../ft_ping.h"

static void	cleanup(t_ping *info) {
	free(info->packet);
	info->packet = NULL;
	if (info->sock_fd >= 0)
		close(info->sock_fd);
	info->sock_fd = -1;
}

static void	setup_ping(t_ping *info) {
	get_addr(info->hostname, &info->target);
	inet_ntop(AF_INET, &info->target.sin_addr, info->target_ip, sizeof(info->target_ip));

	info->sock_fd = create_socket(info->ttl, info->no_route);

	info->packet = calloc(1, sizeof(struct icmphdr) + info->datalen);
	if (info->packet == NULL)
		ft_error(ERR_ALLOC);
}

static void	init_info(t_ping *info) {
	bzero(info, sizeof(*info));
	info->datalen = 56;
	info->ident = getpid() & 0xFFFF;
	info->sock_fd = -1;
}

int	main(int argc, char *argv[]) {

	t_ping	info;
	int		ret_code;

	init_info(&info);
	parse_args(&info, argc, argv);
	setup_ping(&info);

	printf("FT_PING %s (%s): %ld data bytes", info.hostname, info.target_ip, info.datalen);
	if (info.verbose)
		printf(", id 0x%04x = %u", info.ident, info.ident);
	printf("\n");

	build_icmp_packet(&info);

	setup_signal();
	ft_ping(&info);
	ret_code = print_summary(&info);
	cleanup(&info);

	return ret_code;
}
