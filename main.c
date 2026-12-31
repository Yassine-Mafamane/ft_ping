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
		case ERR_SOCKOPT:
			fprintf(stderr, "ft_ping: setsockopt failure.\n");
			break;
		default:
			break;
	}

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

	info->sock_fd = create_socket(info->ttl);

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
	printf("  -s N          send N data octets\n");
	printf("  --ttl N       specify N as time-to-live\n");
	printf("  -v            verbose output\n");
	printf("  -w N          stop after N seconds\n");
	printf("  -l N          send N packets at once before normal mode\n");
	printf("  -?, --help    give this help list\n");
}
static void	usage_error(void) {
	fprintf(stderr, "Try 'ft_ping --help' for more information.\n");
	exit(64);
}

static long	parse_number(char *str, long min, long max) {
	char	*end;
	long	n = strtol(str, &end, 10);

	if (*end != '\0' || n < min || n > max) {
		fprintf(stderr, "ft_ping: invalid value: %s\n", str);
		exit(EXIT_FAILURE);
	}
	return n;
}

// ft_ping [options] host
static void	parse_args(t_ping *info, int argc, char **argv) {
	int	i = 1;

	// Options come first: everything that starts with '-'.
	while (i < argc && argv[i][0] == '-') {
		if (!strcmp(argv[i], "-v"))
			info->verbose = true;
		else if (!strcmp(argv[i], "-?") || !strcmp(argv[i], "--help")) {
			print_help();
			exit(EXIT_SUCCESS);
		}
		else if (!strcmp(argv[i], "--ttl") && i + 1 < argc)
			info->ttl = parse_number(argv[++i], 1, 255);
		else if (!strcmp(argv[i], "-s") && i + 1 < argc)
			info->datalen = parse_number(argv[++i], 0, MAX_DATALEN);
		else if (!strcmp(argv[i], "-w") && i + 1 < argc)
			info->timeout = parse_number(argv[++i], 1, INT_MAX);
		else if (!strcmp(argv[i], "-l") && i + 1 < argc)
			info->preload_n = parse_number(argv[++i], 0, INT_MAX);
		else {
			fprintf(stderr, "ft_ping: invalid option or missing value: '%s'\n", argv[i]);
			usage_error();
		}
		i++;
	}

	// Then exactly one host.
	if (i == argc) {
		fprintf(stderr, "ft_ping: missing host operand\n");
		usage_error();
	}
	if (i != argc - 1) {
		fprintf(stderr, "ft_ping: the host must be the last argument\n");
		usage_error();
	}
	info->hostname = argv[i];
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
