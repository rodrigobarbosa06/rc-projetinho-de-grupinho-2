CC = gcc
CFLAGS = -Wall -Wextra

download: download.c
	$(CC) $(CFLAGS) -o download download.c

clean:
	rm -f download
