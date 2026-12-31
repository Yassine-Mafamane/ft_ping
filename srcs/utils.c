#include "../ft_ping.h"

double	elapsed_ms(struct timeval *last_send)
{
	if (!last_send->tv_sec)
		return 1000;

	struct timeval	now;

	gettimeofday(&now, NULL);

	return (now.tv_sec - last_send->tv_sec) * 1000.0 + (now.tv_usec - last_send->tv_usec) / 1000.0;
}

double	ft_sqrt(double n) {
	double	x = 1;

	for (int i = 0; i < 100; i++)
		x = (x + n / x) / 2;
	return x;
}

void	ft_error(t_err error) {
	switch (error) {
		case ERR_DEST_UNKNOWN:
			fprintf(stderr, "ft_ping: unknown host\n");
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
			fprintf(stderr, "ft_ping: sending packet: %s\n", strerror(errno));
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
