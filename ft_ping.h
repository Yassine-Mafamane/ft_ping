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
#include <limits.h>

/////////////////////////////////////////////////////////

// ICMP type 3: destination unreachable
#define MSG_NET_UNREACH		"Destination Net Unreachable"
#define MSG_HOST_UNREACH	"Destination Host Unreachable"
#define MSG_PROT_UNREACH	"Destination Protocol Unreachable"
#define MSG_PORT_UNREACH	"Destination Port Unreachable"
#define MSG_FRAG_NEEDED		"Fragmentation needed and DF set"
#define MSG_SR_FAILED		"Source Route Failed"
#define MSG_NET_UNKNOWN		"Network Unknown"
#define MSG_HOST_UNKNOWN	"Host Unknown"
#define MSG_HOST_ISOLATED	"Host Isolated"
#define MSG_NET_ANO			"Destination Network Administratively Prohibited"
#define MSG_HOST_ANO		"Destination Host Administratively Prohibited"
#define MSG_NET_UNR_TOS		"Destination Network Unreachable At This TOS"
#define MSG_HOST_UNR_TOS	"Destination Host Unreachable At This TOS"
#define MSG_PKT_FILTERED	"Packet Filtered"
#define MSG_PREC_VIOLATION	"Precedence Violation"
#define MSG_PREC_CUTOFF		"Precedence Cutoff"

// ICMP type 11: time exceeded
#define MSG_EXC_TTL			"Time to live exceeded"
#define MSG_EXC_FRAGTIME	"Frag reassembly time exceeded"

/////////////////////////////////////////////////////////

// Pattern that will be used to fill the data portion of the icmp packet.
# define PING_PATTERN "FortyTwo"
# define PING_PATTERN_LEN (sizeof(PING_PATTERN) - 1)

# define RECV_BUFF_SIZE 65535
# define MIN_IP_HDR_LEN	sizeof(struct iphdr)
# define ICMP_HDR_LEN sizeof(struct icmphdr)

# define MAX_DATALEN 65399	// 65535 - 60 (max IP header) - 76 (max ICMP header) 

typedef enum e_err {
	ERR_DEST_UNKNOWN,
	ERR_ALLOC,
	ERR_SOCK,
	ERR_GETTIME,
	ERR_SENDTO,
	ERR_CHECKSUM_MISSMATCH,
	ERR_PRIV,
	ERR_SOCKOPT
} t_err;

typedef struct s_ping {
	// Target
	char				*hostname;					// Host as typed by the user.
	struct sockaddr_in	target;						// Resolved address, used by sendto.
	char				target_ip[INET_ADDRSTRLEN];	// Same address as text, for printing.

	// Socket
	int					sock_fd;					// Raw ICMP socket.

	// Echo request
	uint8_t				*packet;					// Buffer for ICMP header + data.
	size_t				datalen;					// Data bytes, without the ICMP header.
	uint16_t			ident;						// ICMP id, to recognize our replies (host order).
	uint16_t			seq;						// Sequence number of the next request.
	bool				has_timestamp;				// True if the data can hold a timeval (for the RTT).
	struct timeval		last_send;					// Time of the last send.

	// Statistics
	size_t				transmitted;				// Requests sent.
	size_t				received;					// Valid replies, without duplicates.

	// Options
	bool				verbose;					// Verbose output.
	bool				no_route;					// Send the packet without routing.
	int					ttl;						// Time to live.
	int					timeout;					// Stop the program after timeout.
	int					preload_n;					//-l option. Send n packets before starting normal behavior.

	// Round trip
	double				rtt_min;					// Fastest reply (ms).
	double				rtt_max;					// Slowest reply (ms).
	double				rtt_sum;					// Sum of all times, for the average.
	double				rtt_sum_sq;					// Sum of all times squared, for stddev.
}	t_ping;


// utils.c
int		print_summary(t_ping *info);
void	ft_error(t_err error);
double	elapsed_ms(struct timeval *last_send);
double	ft_sqrt(double n);

// ft_ping.c
void	ft_ping(t_ping *info);
void	setup_signal();

// parse.c
void	parse_args(t_ping *info, int argc, char **argv);

// socket.c
void	get_addr(char *name, struct sockaddr_in *addr);
int		create_socket(int ttl, bool no_route);

// packet.c
void		build_icmp_packet(t_ping *info);
void		send_packet(t_ping * info);
uint16_t	checksum(uint8_t *buffer, size_t len);

// reply.c
void	parse_reply(t_ping *info, uint8_t *buff, size_t len);


#endif
