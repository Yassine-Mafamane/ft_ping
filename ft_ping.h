#ifndef FT_PING_H
# define FT_PING_H

#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <netinet/ip_icmp.h>
#include <sys/time.h>
#include <stdbool.h>
#include <poll.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>

// Pattern that will be used to fill the data portion of the icmp packet.
# define PING_PATTERN "FortyTwo"
# define PING_PATTERN_LEN (sizeof(PING_PATTERN) - 1)

# define RECV_BUFF_SIZE 65535
# define MIN_IP_HDR_LEN	sizeof(struct iphdr)
# define ICMP_HDR_LEN sizeof(struct icmphdr)

typedef enum e_err {
	ERR_NO_DEST,
	ERR_ALLOC,
	ERR_SOCK,
	ERR_GETTIME,
	ERR_SENDTO,
	ERR_CHECKSUM_MISSMATCH
} t_err;

typedef struct s_ping {
	size_t				datalen;					// Default size of icmp data.
	uint16_t			ident;						// Program id used as icmp packets identifier.
	uint16_t			seq;						// Sequence number.
	struct sockaddr_in	target; 					// Target ip
	char				target_ip[INET_ADDRSTRLEN];	// Target ip as string.
	uint8_t *			packet;
	int					sock_fd;
	bool				has_timestamp;
	size_t				transmitted;
	size_t				received;
	size_t				lost;
	struct timeval		last;
	char *				hostname;
} t_ping;

// main.c
void	ft_error(t_err error, char *args[]);


// net.c
void	get_addr(char *name, struct sockaddr_in *addr);
void	build_icmp_packet(t_ping *info);
int		create_socket();
void	ft_ping(t_ping *info);
void	setup_signal();

#endif
