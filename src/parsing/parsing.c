# include "ft_nmap.h"

// ft_nmap [--help] 
// [--ports [NUMBER/RANGED]] 
// --ip IP_ADDRESS or --file FILE
// [--speedup [NUMBER]] 
// [--scan [TYPE]]

typedef struct s_scan_type {
    char  *name;
    uint8_t     flag;
}   t_scan_type;

static const t_scan_type scan_list[] = {
    {"SYN", SCAN_SYN},
    {"NULL", SCAN_NULL},
    {"FIN", SCAN_FIN},
    {"XMAS", SCAN_XMAS},
    {"ACK", SCAN_ACK},
    {"UDP", SCAN_UDP},
};
 
bool    ports_parser(t_data *ctx, char *value);
bool    ip_parser(t_data *ctx, char *value);
bool    file_parser(t_data *ctx, char *value);
bool    speed_parser(t_data *ctx, char *value);
bool    scan_parser(t_data *ctx, char *value);
bool    help_display(t_data *ctx, char *value);

typedef struct s_parser {
	char	*func_name;
	bool    (*run)(t_data *ctx, char *value);	
}	t_parser;
 
static const t_parser parsing_list[] = { 
	{"--ports", ports_parser},
	{"--speedup", speed_parser},
	{"--scan", scan_parser},
	{"--help", help_display},
	{"--file", file_parser},
	{"--ip", ip_parser},
};

// with ports the input can be :
// a range : 1-1024 or 1024-2047 (we can only scan 1024 for the subject)
// specified ports like : '1' or '2' or '1,2'
// combined : '1,5-10,17' 
bool    ports_parser(t_data *ctx, char *value) {
    return (true);
}

bool    ip_parser(t_data *ctx, char *value) {
    return (true);
}

bool    file_parser(t_data *ctx, char *value) {
    return (true);
}

bool    speed_parser(t_data *ctx, char *value) {
    if (!value) {
        printf_fd(2, "[ERROR] speed_parser : missing value.\n");
        return(false);
    }

    int param = ft_atoi(value);
    if (param > 0 && param < 251) {
        ctx->speed_param = param;
        return (true);
    }
    else {
        printf_fd(2, "[ERROR] speed_parser : invalid value.\n");
        printf_fd(2, "[INFO] speed parameter must be in this range '1-250'.\n");
        return(false);        
    }
}

// SYN/NULL/FIN/XMAS/ACK/UDP
bool    scan_parser(t_data *ctx, char *value) {
    const size_t    count = sizeof(scan_list) / sizeof(t_scan_type);
    size_t          i = 0;
    size_t          j = 0;
    char            **params;

    if (!value) {
        printf_fd(2, "[ERROR] scan_parser : missing value.\n");
        return (false);
    }
    params = ft_split(value, ',');
    if (!params) {
        printf_fd(2, "[ERROR] scan_parser : allocation failed.\n");
        return (false);
    }
    while (params[j]) {
        for (i = 0; i < count; i++) {
            if (ft_strcmp(params[j], scan_list[i].name) == 0) {
                ADD_SCAN(ctx->scan_mask, scan_list[i].flag);
                break;
            }
        }
        if (i == count) {
            printf_fd(2, "[ERROR] scan_parser : unknown scan type '%s'.\n", params[j]);
            ft_free_char_tab(params);
            return (false);
        }
        j++;
    }
    ft_free_char_tab(params);
    if (j == 0) {
        printf_fd(2, "[ERROR] scan_parser : empty value.\n");
        return (false);
    }
    return (true);
}

bool    help_display(t_data *ctx, char *value) {
    return(true);
}

t_data  *global_parser(char **argv, int argc) {
    int     i = 1;
    int     j = 0;
    t_data  *ctx = malloc(sizeof(t_data));

    while (i < argc && argv[i]) {
        for (j = 0; j < (int)(sizeof(parsing_list) / sizeof(t_parser)); j++) {
            if (ft_strcmp(parsing_list[j].func_name, argv[i]) == 0) {
                i++;
                if (!parsing_list[j].run(ctx, argv[i])) { // check argv in every function
                    clean_exit(ctx);
                }
                break;
            }
        }
        if (j == (int)sizeof(parsing_list) / sizeof(t_parser)) {
            printf_fd(2, "[ERROR] global_parser : Invalid option %s.\n", argv[i]);
            printf_fd(2, "[INFO] use the --help option.\n");
            clean_exit(ctx);
        }
        i++;
    }
    return (ctx);
}
