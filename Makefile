NAME		:= woody_woodpacker
CC		:= cc
CFLAGS		:= -Wall -Wextra -Werror -O2 -std=c11
LDFLAGS	:= 

INCDIR		:= include
SRCDIR		:= src

SRC		:= \
	$(SRCDIR)/main.c \
	$(SRCDIR)/elf/map.c \
	$(SRCDIR)/pack/encrypt.c \
	$(SRCDIR)/pack/inject.c \
	$(SRCDIR)/crypto/xtea.c

OBJ		:= $(SRC:.c=.o)

CPPFLAGS	:= -I$(INCDIR)

.PHONY: all clean fclean re

all: $(NAME)

$(NAME): $(OBJ)
	$(CC) $(CFLAGS) $(OBJ) -o $@ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@


clean:
	rm -f $(OBJ)

fclean: clean
	rm -f $(NAME) woody

re: fclean all


