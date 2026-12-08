/*
 * CGI request parsing as every Nagios CGI does it: getcgivars() (cgi/getcgi.c)
 * reads QUERY_STRING, HTTP_COOKIE (NagFormId) and HTTP_ACCEPT_LANGUAGE, splits,
 * unescapes and sanitizes them; every name and value is then fed through the
 * output encoders the CGIs apply to user input (html_encode, escape_string,
 * url_encode in cgi/cgiutils.c).
 *
 * Input: QUERY_STRING '\n' HTTP_COOKIE '\n' HTTP_ACCEPT_LANGUAGE (missing parts
 * are empty). Only GET is used: the POST path reads stdin and exit()s on a bad
 * CONTENT_LENGTH. State: the environment and the locale are reset per input.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <locale.h>
#include "../../include/config.h"
#include "../../include/common.h"
#include "../../include/objects.h"
#include "../../include/cgiutils.h"
#include "../../include/getcgi.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	char *buf = malloc(size + 1);
	char *parts[3] = {"", "", ""};
	char **vars;
	int i, p = 0;
	if (!buf)
		return 0;
	memcpy(buf, data, size);
	buf[size] = '\0';
	parts[0] = buf;
	for (i = 0; i < (int)size && p < 2; i++) {
		if (buf[i] == '\n') {
			buf[i] = '\0';
			parts[++p] = buf + i + 1;
		}
	}
	setenv("REQUEST_METHOD", "GET", 1);
	setenv("QUERY_STRING", parts[0], 1);
	setenv("HTTP_COOKIE", parts[1], 1);
	setenv("HTTP_ACCEPT_LANGUAGE", parts[2], 1);

	vars = getcgivars();
	for (i = 0; vars[i] != NULL; i++) {
		/* the encoders return cgiutils.c's own (reused) buffers: not freed here */
		html_encode(vars[i], FALSE);
		html_encode(vars[i], TRUE);
		escape_string(vars[i]);
		url_encode(vars[i]);
	}
	free_cgivars(vars);
	free(buf);
	setlocale(LC_ALL, "C");
	return 0;
}
