#include "../ft_ping.h"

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

	for (long i = 0; i <= info->preload_n && !g_stop; i++)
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
