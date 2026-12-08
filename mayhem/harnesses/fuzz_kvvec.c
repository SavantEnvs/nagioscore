/*
 * The worker / query-handler wire format of libnagios: raw socket bytes are
 * framed by iocache + worker_ioc2msg (lib/iocache.c, lib/worker.c), each message
 * is parsed into a key/value vector (worker_buf2kvvec_prealloc -> buf2kvvec_prealloc,
 * lib/kvvec.c), and serialized back (kvvec2buf), as the core and workers do.
 * A second pass parses the whole input with buf2kvvec using '=' and '\n',
 * the separators the query handler uses. No state is kept between inputs.
 *
 * buf2kvvec(str, len, ...) reads str[len] (lib/kvvec.c: the str[offset] test
 * after the last key and the memchr length), and every in-tree caller passes a
 * buffer with a readable terminator there: strlen()-sized strings
 * (lib/worker.c, base/config.c), iocache messages followed by their delimiter
 * (lib/worker.c, lib/wproc.c, base/workers.c), and the query handler's
 * "\0"-delimited iocache buffer (base/query-handler.c -> base/utils.c,
 * base/workers.c). So the second pass gets a NUL-terminated copy, the shape
 * those callers hand it; libFuzzer's exact-size buffer has no such byte.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "libnagios.h"

/* lib/worker.c: the separators of the worker wire format */
#define PAIR_SEP 0
#define KV_SEP '='

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	iocache *ioc;
	char *msg;
	unsigned long len;
	struct kvvec *kvv;
	struct kvvec_buf *kvb;
	char *buf;

	if (size == 0 || size > 1 << 20)
		return -1;
	ioc = iocache_create(size + 1);
	if (!ioc)
		return 0;
	iocache_add(ioc, (char *)data, size);
	while ((msg = worker_ioc2msg(ioc, &len, 0)) != NULL) {
		struct kvvec mkvv = KVVEC_INITIALIZER;
		if (worker_buf2kvvec_prealloc(&mkvv, msg, len, KVVEC_COPY) > 0) {
			kvvec_sort(&mkvv);
			kvb = kvvec2buf(&mkvv, KV_SEP, PAIR_SEP, 0);
			if (kvb) {
				free(kvb->buf);
				free(kvb);
			}
		}
		/* mkvv is on the stack: kvvec_destroy() would free(&mkvv) (lib/kvvec.c) */
		kvvec_free_kvpairs(&mkvv, KVVEC_FREE_ALL);
		free(mkvv.kv);
	}
	iocache_destroy(ioc);

	buf = malloc(size + 1);
	if (!buf)
		return 0;
	memcpy(buf, data, size);
	buf[size] = 0;
	kvv = buf2kvvec(buf, size, '=', '\n', KVVEC_COPY);
	if (kvv) {
		kvb = kvvec2buf(kvv, '=', '\n', 4);
		if (kvb) {
			free(kvb->buf);
			free(kvb);
		}
		kvvec_destroy(kvv, KVVEC_FREE_ALL);
	}
	free(buf);
	return 0;
}
