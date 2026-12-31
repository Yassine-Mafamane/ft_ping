FLAGS = -Wall -Wextra -Werror

SRCS = srcs/main.c srcs/ft_ping.c srcs/packet.c srcs/parse.c srcs/reply.c srcs/socket.c srcs/utils.c
OBJS = $(SRCS:.c=.o)
NAME = ft_ping

all: $(NAME)

$(NAME): $(OBJS)
	@cc $(FLAGS) $(OBJS) -o $(NAME)

%.o : %.c ft_ping.h
	cc $(FLAGS) -c $< -o $@

clean:
	@rm -f $(OBJS)

fclean: clean
	@rm -f $(NAME)

re: fclean all

.PHONY: all clean fclean re