# pragma once

#include "../OctoLIB/include/libft.h"

// * included by libft.h
// # include <stdlib.h>
// # include <stdio.h>
// # include <ctype.h>
// # include <unistd.h>
// # include <stdarg.h>
// # include <fcntl.h>
// # include <stdbool.h>

#include <pthread.h>
#include <pcap.h>
#include <netinet/in.h>
#include <stdint.h>

// If not specified the port scanning goes frome 1 to 1024
// but the max we can scan at a time is 1024
# define MAX_PORT_NB 1024

# define SCAN_SYN   (1 << 0)    // 000001
# define SCAN_NULL  (1 << 1)    // 000010
# define SCAN_ACK   (1 << 2)    // 000100
# define SCAN_FIN   (1 << 3)    // 001000
# define SCAN_XMAS  (1 << 4)    // 010000
# define SCAN_UDP   (1 << 5)    // 100000

# define SCAN_ALL   (SCAN_SYN | SCAN_NULL | SCAN_ACK \
                    | SCAN_FIN | SCAN_XMAS | SCAN_UDP)

# define ADD_SCAN(mask, scan)   ((mask) |= (scan))
# define HAS_SCAN(mask, scan)   (((mask) & (scan)) != 0)


typedef struct s_target_list {
    char                    *name;
    struct sockaddr_in      addr;
    struct s_target_list    *next;
}   t_target_list;

typedef struct s_data {
    t_target_list   *target;
    int             speed_param;
    uint8_t         scan_mask;
}   t_data;

void    clean_exit(t_data *ctx);

t_data  *global_parser(char **argv, int argc);