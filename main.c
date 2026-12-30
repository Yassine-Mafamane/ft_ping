#include "ft_ping.h"

double	ft_sqrt(double n) {
	double	x = 1;

	for (int i = 0; i < 100; i++)
		x = (x + n / x) / 2;
	return x;
}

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
			fprintf(stderr, "ft_ping: usage error: Destination address required.\n");
			break;
		case ERR_DEST_UNKNOWN:
			fprintf(stderr, "ft_ping: unknown host.\n");
			break;
		case ERR_ALLOC:
			fprintf(stderr, "ft_ping: memory allocation failure.\n");
			break;
		case ERR_SOCK:
			fprintf(stderr, "ft_ping: socket creation failure.\n");
			break;
		case ERR_GETTIME:
			fprintf(stderr, "ft_ping: gettimeofday failure.\n");
			break;
		case ERR_SENDTO:
			fprintf(stderr, "ft_ping: sending packet: %s.\n", strerror(errno));
			break;
		case ERR_CHECKSUM_MISSMATCH:
			fprintf(stderr, "ft_ping: checksum mismatch.\n");
			break;
		case ERR_PRIV:
			fprintf(stderr, "ft_ping: Lacking privilege for icmp socket.\n");
			break;
		default:
			break;
	}

	// TODO : Clean ressources and use appropriate exit codes.
	exit(EXIT_FAILURE);
}

int	print_summary(t_ping *info) {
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

	if (info->received > 0 && info->has_timestamp) {
		double	avg = info->rtt_sum / info->received;
		double	variance = info->rtt_sum_sq / info->received - avg * avg;

		if (variance < 0)
			variance = 0;
		printf("round-trip min/avg/max/stddev = %.3f/%.3f/%.3f/%.3f ms\n", info->rtt_min, avg, info->rtt_max, ft_sqrt(variance));
	}

	return (info->received ? 0 : 1);
}

static void	setup_ping(t_ping *info) {
	get_addr(info->hostname, &info->target);
	inet_ntop(AF_INET, &info->target.sin_addr, info->target_ip, sizeof(info->target_ip));

	info->sock_fd = create_socket();

	info->packet = calloc(1, sizeof(struct icmphdr) + info->datalen);
	if (info->packet == NULL)
		ft_error(ERR_ALLOC, NULL);
}

static void	init_info(t_ping *info) {
	bzero(info, sizeof(*info));
	info->datalen = 56;
	info->ident = getpid() & 0xFFFF;
	info->sock_fd = -1;
}

static void	print_help(void) {
	printf("Usage: ft_ping [OPTION...] HOST\n");
	printf("Send ICMP ECHO_REQUEST packets to a network host.\n\n");
	printf("  -v            verbose output\n");
	printf("  -?, --help    give this help list\n");
}

static void	usage_error(void) {
	fprintf(stderr, "Try 'ft_ping --help' for more information.\n");
	exit(64);
}

static void	parse_args(t_ping *info, int argc, char **argv) {
	static const struct option	long_opts[] = {
		{"help", no_argument, NULL, 'h'},
		{NULL, 0, NULL, 0}
	};
	int	opt;

	opterr = 0;	// We print the errors ourselves.

	while ((opt = getopt_long(argc, argv, "v", long_opts, NULL)) != -1) {
		if (opt == 'v')
			info->verbose = true;
		else if (opt == 'h' || optopt == '?') {
			print_help();
			exit(EXIT_SUCCESS);
		}
		else {
			if (optopt != 0)
				fprintf(stderr, "ft_ping: invalid option -- '%c'\n", optopt);
			else
				fprintf(stderr, "ft_ping: unrecognized option '%s'\n", argv[optind - 1]);
			usage_error();
		}
	}

	if (optind == argc) {
		fprintf(stderr, "ft_ping: missing host operand\n");
		usage_error();
	}
	if (argc - optind > 1) {
		fprintf(stderr, "ft_ping: only one host is supported\n");
		usage_error();
	}
	info->hostname = argv[optind];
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
