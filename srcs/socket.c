#include "../ft_ping.h"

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
		ft_error(ERR_DEST_UNKNOWN);

	*addr = *((struct sockaddr_in *)result->ai_addr);

	freeaddrinfo(result);
}

int	create_socket(int ttl, bool no_route) {
	int fd;
	int	on = 1;

	fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (fd < 0) {
		if (errno == EPERM)
			ft_error(ERR_PRIV);
		else
			ft_error(ERR_SOCK);	
	}

	// Allow broadcast addresses, like real ping.
	if (setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)) < 0)
		ft_error(ERR_SOCKOPT);
	
	//
	if (ttl != 0 && setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)) < 0)
		ft_error(ERR_SOCKOPT);
	
	if (no_route && setsockopt(fd, SOL_SOCKET, SO_DONTROUTE, &on, sizeof(on)) < 0)
		ft_error(ERR_SOCKOPT);

	return fd;
}
