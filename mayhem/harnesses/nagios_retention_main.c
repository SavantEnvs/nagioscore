/*
 * File-input driver for the daemon's retention-file reader
 * (read_initial_state_information() -> xrddefault_read_state_information(),
 * xdata/xrddefault.c: host/service/contact state, comments, downtimes, custom
 * variables). The input file becomes the state_retention_file of upstream's
 * fixture config (see NAGIOS_FIXTURE_CFG), and the daemon's own
 * main() (base/nagios.c, compiled with -Dmain=nagios_upstream_main) runs
 * `nagios -s <cfg>`: verify the config, read the retention data, compute the
 * schedule, print it and exit. One input per process (the daemon exit()s).
 *
 * The config copy (and the daemon's log) go into a fresh mkdtemp() dir under
 * $TMPDIR, removed at exit;
 * fixture paths are made absolute (nagios resolves them against the config's dir).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>
#include <dirent.h>

#ifndef NAGIOS_FIXTURE_DIR
#define NAGIOS_FIXTURE_DIR "/mayhem/t"
#endif
/* t/etc/nagios-test-downtime.cfg (+ test_downtime.cfg: 4 hosts, services svc/svc2): the
   fixture whose schedule summary is well-defined (nagios.cfg divides 0/0 in
   display_scheduling_info(), a UBSan stop on every input) */
#ifndef NAGIOS_FIXTURE_CFG
#define NAGIOS_FIXTURE_CFG NAGIOS_FIXTURE_DIR "/etc/nagios-test-downtime.cfg"
#endif

int nagios_upstream_main(int argc, char **argv);

static char tmpdir[PATH_MAX];
static char nagios_cfg[PATH_MAX + 16];

/* the daemon creates its log (log_file=nagios.log) next to the config: remove all */
static void cleanup_tmp(void) {
	DIR *d = opendir(tmpdir);
	struct dirent *e;
	char path[PATH_MAX + 260];
	if (d) {
		while ((e = readdir(d)) != NULL) {
			if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
				continue;
			snprintf(path, sizeof(path), "%s/%s", tmpdir, e->d_name);
			unlink(path);
		}
		closedir(d);
	}
	rmdir(tmpdir);
}

int main(int argc, char **argv) {
	const char *tmp = getenv("TMPDIR");
	char input_path[PATH_MAX];
	char line[4096];
	FILE *in, *out;

	if (argc < 2) {
		fprintf(stderr, "usage: %s <retention.dat>\n", argv[0]);
		return 2;
	}
	if (!realpath(argv[1], input_path)) {
		perror(argv[1]);
		return 2;
	}
	snprintf(tmpdir, sizeof(tmpdir), "%s/nagiosret.XXXXXX", (tmp && *tmp) ? tmp : "/tmp");
	if (!mkdtemp(tmpdir)) {
		perror("mkdtemp");
		return 2;
	}
	snprintf(nagios_cfg, sizeof(nagios_cfg), "%s/nagios.cfg", tmpdir);
	atexit(cleanup_tmp);

	in = fopen(NAGIOS_FIXTURE_CFG, "r");
	out = fopen(nagios_cfg, "w");
	if (!in || !out) {
		perror("writing fixture config");
		return 2;
	}
	while (fgets(line, sizeof(line), in)) {
		char *eq = strchr(line, '=');
		if (line[0] == '#' || !eq) {
			fputs(line, out);
			continue;
		}
		*eq = '\0';
		if (!strcmp(line, "state_retention_file"))
			fprintf(out, "%s=%s\n", line, input_path);
		else if (!strcmp(line, "retain_state_information"))
			fprintf(out, "%s=1\n", line);
		/* `nagios -s` drops privileges to nagios_user/nagios_group when run as
		   root (as Mayhem does); the fixture's "nagios" account does not exist in
		   the image, so every input would abort. Name the running uid/gid
		   instead, which makes drop_privileges() a no-op. */
		else if (!strcmp(line, "nagios_user"))
			fprintf(out, "%s=%u\n", line, (unsigned)getuid());
		else if (!strcmp(line, "nagios_group"))
			fprintf(out, "%s=%u\n", line, (unsigned)getgid());
		else if (eq[1] != '/' && (!strncmp(eq + 1, "../", 3) || !strcmp(line, "cfg_file") ||
		                          !strcmp(line, "resource_file") || !strcmp(line, "cfg_dir")))
			fprintf(out, "%s=%s/etc/%s", line, NAGIOS_FIXTURE_DIR, eq + 1);
		else
			fprintf(out, "%s=%s", line, eq + 1);
	}
	fclose(in);
	fclose(out);

	{
		char *nargv[] = {argv[0], "-s", nagios_cfg, NULL};
		return nagios_upstream_main(3, nargv);
	}
}
