#include "../ft_ping.h"

static void	print_help(void) {
	printf("Usage: ft_ping [OPTION...] HOST\n");
	printf("Send ICMP ECHO_REQUEST packets to a network host.\n\n");
	printf("  -s N          send N data octets\n");
	printf("  --ttl N       specify N as time-to-live\n");
	printf("  -r            send directly to a host on an attached network\n");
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
void	parse_args(t_ping *info, int argc, char **argv) {
	int	i = 1;

	// Options come first: everything that starts with '-'.
	while (i < argc && argv[i][0] == '-') {
		if (!strcmp(argv[i], "-v"))
			info->verbose = true;
		else if (!strcmp(argv[i], "-r"))
			info->no_route = true;
		else if (!strcmp(argv[i], "--ttl") && i + 1 < argc)
			info->ttl = parse_number(argv[++i], 1, 255);
		else if (!strcmp(argv[i], "-s") && i + 1 < argc)
			info->datalen = parse_number(argv[++i], 0, MAX_DATALEN);
		else if (!strcmp(argv[i], "-w") && i + 1 < argc)
			info->timeout = parse_number(argv[++i], 1, INT_MAX);
		else if (!strcmp(argv[i], "-l") && i + 1 < argc)
			info->preload_n = parse_number(argv[++i], 0, INT_MAX);
		else if (!strcmp(argv[i], "-?") || !strcmp(argv[i], "--help")) {
			print_help();
			exit(EXIT_SUCCESS);
		}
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