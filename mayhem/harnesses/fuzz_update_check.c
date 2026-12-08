/*
 * The update-check HTTP response parser in query_update_api() (base/utils.c):
 * the daemon sends a request to api.nagios.org and parses the reply's header
 * and var=value body (UPDATE_AVAILABLE, UPDATE_VERSION, ...). The network is
 * mocked here: these three functions replace base/netutils.c (the socket layer,
 * as upstream's t-tap/stub_netutils.c does) and hand the fuzz input to
 * query_update_api() as the received bytes. The daemon objects are linked
 * unmodified. State: the version strings the parser stores are freed per input.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include "../../include/config.h"
#include "../../include/common.h"
#include "../../include/nagios.h"
#include "../../include/netutils.h"

extern char *new_program_version;
extern char *last_program_version;
extern int update_available;

int query_update_api(void);

static const uint8_t *cur_data;
static size_t cur_size;

int my_tcp_connect(const char *host_name, int port, int *sd, int timeout) {
	(void)host_name; (void)port; (void)timeout;
	*sd = open("/dev/null", O_RDONLY);
	return (*sd >= 0) ? OK : ERROR;
}

int my_sendall(int s, const char *buf, int *len, int timeout) {
	(void)s; (void)buf; (void)len; (void)timeout;
	return OK;
}

int my_recvall(int s, char *buf, int *len, int timeout) {
	size_t n = cur_size;
	(void)s; (void)timeout;
	if (n > (size_t)*len)
		n = (size_t)*len;
	memcpy(buf, cur_data, n);
	*len = (int)n;
	return OK;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	cur_data = data;
	cur_size = size;
	update_available = FALSE;
	query_update_api();
	free(new_program_version);
	new_program_version = NULL;
	free(last_program_version);
	last_program_version = NULL;
	return 0;
}
