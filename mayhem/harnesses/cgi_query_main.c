/*
 * File-input driver for a Nagios CGI. The CGI's own main() is compiled unmodified
 * with -Dmain=cgi_main and runs once per process, as under a web server (CGIs
 * exit() on bad input, so these are file-input targets, not libFuzzer loops).
 *
 * The request is a fixed, authenticated GET against upstream's test fixtures
 * (t/etc/cgi.cfg, t/etc/nagios.cfg, t/var/objects.cache, t/var/status.dat,
 * t/var/nagios.log). Two modes, chosen at compile time:
 *   - default: the input file is the request's QUERY_STRING;
 *   - -DCGI_INPUT_DIRECTIVE='"status_file"' (or object_cache_file, log_file): the
 *     input file replaces that data file in the main config, and the query is
 *     the fixed -DCGI_FIXED_QUERY. This fuzzes the CGIs' readers of status.dat,
 *     objects.cache and the log files.
 *
 * The driver writes a private copy of cgi.cfg/nagios.cfg (fixture paths made
 * absolute, the one directive replaced) into a fresh mkdtemp() dir under $TMPDIR,
 * with an empty external-command file (cmd.cgi appends to it), removed again at
 * exit. Nothing else is written.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>

#ifndef NAGIOS_FIXTURE_DIR
#define NAGIOS_FIXTURE_DIR "/mayhem/t"
#endif

#ifdef CGI_MAIN_ARGS
int cgi_main(int argc, char **argv);
#else
int cgi_main(void);
#endif

static char tmpdir[PATH_MAX];
static char cgi_cfg[PATH_MAX + 16];
static char nagios_cfg[PATH_MAX + 16];
static char command_file[PATH_MAX + 16];

static void cleanup(void) {
	unlink(cgi_cfg);
	unlink(nagios_cfg);
	unlink(command_file);
	rmdir(tmpdir);
}

static char *slurp(const char *path) {
	FILE *fp = fopen(path, "rb");
	char *buf;
	long n;
	if (!fp)
		return NULL;
	fseek(fp, 0, SEEK_END);
	n = ftell(fp);
	fseek(fp, 0, SEEK_SET);
	if (n < 0)
		n = 0;
	buf = calloc(1, (size_t)n + 1);
	if (buf && fread(buf, 1, (size_t)n, fp) != (size_t)n) {
		free(buf);
		buf = NULL;
	}
	fclose(fp);
	return buf;
}

/* copy the fixture nagios.cfg, making relative paths absolute (nagios resolves them
   against the config file's directory) and replacing `directive` with `value` */
static int write_nagios_cfg(const char *directive, const char *value) {
	FILE *in = fopen(NAGIOS_FIXTURE_DIR "/etc/nagios.cfg", "r");
	FILE *out = fopen(nagios_cfg, "w");
	char line[4096];
	if (!in || !out)
		return -1;
	while (fgets(line, sizeof(line), in)) {
		char *eq = strchr(line, '=');
		if (line[0] == '#' || !eq) {
			fputs(line, out);
			continue;
		}
		*eq = '\0';
		if (directive && !strcmp(line, directive))
			fprintf(out, "%s=%s\n", line, value);
		else if (!strcmp(line, "command_file"))   /* cmd.cgi writes commands here */
			fprintf(out, "%s=%s\n", line, command_file);
		else if (eq[1] != '/' && (!strncmp(eq + 1, "../", 3) || !strcmp(line, "cfg_file") ||
		                          !strcmp(line, "resource_file") || !strcmp(line, "cfg_dir")))
			fprintf(out, "%s=%s/etc/%s", line, NAGIOS_FIXTURE_DIR, eq + 1);
		else
			fprintf(out, "%s=%s", line, eq + 1);
	}
	fclose(in);
	fclose(out);
	return 0;
}

static int write_cgi_cfg(void) {
	FILE *in = fopen(NAGIOS_FIXTURE_DIR "/etc/cgi.cfg", "r");
	FILE *out = fopen(cgi_cfg, "w");
	char line[4096];
	if (!in || !out)
		return -1;
	fprintf(out, "main_config_file=%s\n", nagios_cfg);
#ifdef CGI_COOKIE_FAIL_OPEN
	/* cmd.cgi: the CSRF form id is random per request; accept a missing one, so
	   the fuzzer can reach command validation and formatting */
	fprintf(out, "cgi_cookie_fail_open=1\n");
#endif
	while (fgets(line, sizeof(line), in))
		if (strncmp(line, "main_config_file=", 17))
			fputs(line, out);
	fclose(in);
	fclose(out);
	return 0;
}

int main(int argc, char **argv) {
	const char *tmp = getenv("TMPDIR");
	const char *directive = NULL, *value = NULL;
	char *query;
	char input_path[PATH_MAX];

	if (argc < 2) {
		fprintf(stderr, "usage: %s <input-file>\n", argv[0]);
		return 2;
	}
#ifdef CGI_INPUT_DIRECTIVE
	if (!realpath(argv[1], input_path)) {
		perror(argv[1]);
		return 2;
	}
	directive = CGI_INPUT_DIRECTIVE;
	value = input_path;
	query = strdup(CGI_FIXED_QUERY);
#else
	(void)input_path;
	query = slurp(argv[1]);
	if (!query) {
		perror(argv[1]);
		return 2;
	}
#endif

	snprintf(tmpdir, sizeof(tmpdir), "%s/nagioscgi.XXXXXX", (tmp && *tmp) ? tmp : "/tmp");
	if (!mkdtemp(tmpdir)) {
		perror("mkdtemp");
		return 2;
	}
	snprintf(cgi_cfg, sizeof(cgi_cfg), "%s/cgi.cfg", tmpdir);
	snprintf(nagios_cfg, sizeof(nagios_cfg), "%s/nagios.cfg", tmpdir);
	snprintf(command_file, sizeof(command_file), "%s/nagios.cmd", tmpdir);
	atexit(cleanup);
	{
		FILE *cf = fopen(command_file, "w");
		if (cf)
			fclose(cf);
	}
	if (write_nagios_cfg(directive, value) || write_cgi_cfg()) {
		perror("writing fixture config");
		return 2;
	}

	setenv("NAGIOS_CGI_CONFIG", cgi_cfg, 1);
	setenv("REQUEST_METHOD", "GET", 1);
	setenv("REMOTE_USER", "nagiosadmin", 1);
	setenv("QUERY_STRING", query, 1);
#ifdef CGI_MAIN_ARGS
	{
		char *cargv[] = {argv[0], NULL};
		return cgi_main(1, cargv);
	}
#else
	return cgi_main();
#endif
}
