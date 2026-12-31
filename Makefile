FLAGS = -Wall -Wextra -Werror

SRCS = main.c ft_ping.c packet.c parse.c reply.c socket.c utils.c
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