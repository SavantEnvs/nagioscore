/*
 * File-input driver for the daemon's external-command parser
 * (process_external_command1() -> process_external_command2() and the per-command
 * argument parsers in base/commands.c: comments, downtime scheduling, passive
 * check results, acknowledgements, custom variables, attribute changes).
 *
 * The daemon is initialised as `nagios -v` does (reset_variables, read_main_config_file,
 * read_all_object_data, pre_flight_check) over upstream's fixture
 * t/etc/nagios-test-downtime.cfg (4 hosts, services svc/svc2), plus the event queue,
 * comment and downtime data. Each input line is then one command, sent as
 * "[<time>] <NAME>;<args>" exactly as read from the command pipe.
 *
 * Commands are ALLOW-LISTED: the first byte of a line picks the command name from
 * the table below (state-changing commands only); the rest of the line is its
 * argument string, fuzzed verbatim. Commands that execute programs, read or write
 * files (PROCESS_FILE, SAVE/READ_STATE_INFORMATION, RESTART/SHUTDOWN, custom
 * notifications) are not in the table. No workers are spawned, so a command that
 * would run a check, notification or event handler only queues it.
 *
 * Built with -DCHECK_RESULT_FILE_MODE, the same driver instead feeds the input as a
 * check-result spool file to process_check_result_file() (base/utils.c: the
 * spool-file parser, unescape_check_result_output, then process_check_result ->
 * handle_async_{host,service}_check_result and plugin output/perfdata parsing in
 * base/checks.c). The daemon deletes a spool file once read, so it processes a
 * copy of the input inside the private temp dir.
 *
 * Built with -DMACRO_MODE, it instead expands the input as a command line with
 * process_macros_r() (common/macros.c) in the context of fixture service host1/svc
 * (grab_host_macros_r + grab_service_macros_r): on-demand $HOSTxxx:name$ macros,
 * $ARGn$/$USERn$, custom variables. The first input byte selects the escaping
 * options (STRIP_ILLEGAL/ESCAPE/URL_ENCODE_MACRO_CHARS), the rest is the text.
 *
 * One input per process (the daemon exit()s on fatal errors). The config copy and
 * the daemon's log live in a fresh mkdtemp() dir under $TMPDIR, removed at exit.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>
#include <dirent.h>
#include "../../include/config.h"
#include "../../include/common.h"
#include "../../include/nagios.h"
#include "../../include/comments.h"
#include "../../include/downtime.h"
#include "../../include/macros.h"

#ifndef NAGIOS_FIXTURE_DIR
#define NAGIOS_FIXTURE_DIR "/mayhem/t"
#endif
/* t/etc/nagios-test-downtime.cfg (+ test_downtime.cfg: 4 hosts, services svc/svc2): the
   fixture whose schedule summary is well-defined (nagios.cfg divides 0/0 in
   display_scheduling_info(), a UBSan stop on every input) */
#ifndef NAGIOS_FIXTURE_CFG
#define NAGIOS_FIXTURE_CFG NAGIOS_FIXTURE_DIR "/etc/nagios-test-downtime.cfg"
#endif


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

static const char *allowed_commands[] = {
	"ADD_HOST_COMMENT",
	"ADD_SVC_COMMENT",
	"DEL_HOST_COMMENT",
	"DEL_SVC_COMMENT",
	"DEL_ALL_HOST_COMMENTS",
	"DEL_ALL_SVC_COMMENTS",
	"SCHEDULE_HOST_DOWNTIME",
	"SCHEDULE_SVC_DOWNTIME",
	"SCHEDULE_HOST_SVC_DOWNTIME",
	"SCHEDULE_HOSTGROUP_HOST_DOWNTIME",
	"SCHEDULE_HOSTGROUP_SVC_DOWNTIME",
	"SCHEDULE_SERVICEGROUP_SVC_DOWNTIME",
	"SCHEDULE_AND_PROPAGATE_HOST_DOWNTIME",
	"SCHEDULE_AND_PROPAGATE_TRIGGERED_HOST_DOWNTIME",
	"DEL_HOST_DOWNTIME",
	"DEL_SVC_DOWNTIME",
	"DEL_DOWNTIME_BY_HOST_NAME",
	"DEL_DOWNTIME_BY_HOSTGROUP_NAME",
	"DEL_DOWNTIME_BY_START_TIME_COMMENT",
	"PROCESS_HOST_CHECK_RESULT",
	"PROCESS_SERVICE_CHECK_RESULT",
	"ACKNOWLEDGE_HOST_PROBLEM",
	"ACKNOWLEDGE_SVC_PROBLEM",
	"CHANGE_HOST_NOTIFICATION_TIMEPERIOD",
	"CHANGE_RETRY_HOST_CHECK_INTERVAL",
	"REMOVE_HOST_ACKNOWLEDGEMENT",
	"REMOVE_SVC_ACKNOWLEDGEMENT",
	"CHANGE_CUSTOM_HOST_VAR",
	"CHANGE_CUSTOM_SVC_VAR",
	"CHANGE_CUSTOM_CONTACT_VAR",
	"CHANGE_NORMAL_HOST_CHECK_INTERVAL",
	"CHANGE_RETRY_SVC_CHECK_INTERVAL",
	"CHANGE_MAX_HOST_CHECK_ATTEMPTS",
	"CHANGE_MAX_SVC_CHECK_ATTEMPTS",
	"CHANGE_HOST_CHECK_TIMEPERIOD",
	"CHANGE_SVC_NOTIFICATION_TIMEPERIOD",
	"CHANGE_CONTACT_HOST_NOTIFICATION_TIMEPERIOD",
	"CHANGE_HOST_MODATTR",
	"CHANGE_SVC_MODATTR",
	"CHANGE_CONTACT_MODATTR",
	"CHANGE_HOST_CHECK_COMMAND",
	"CHANGE_SVC_CHECK_COMMAND",
	"CHANGE_SVC_EVENT_HANDLER",
	"ENABLE_SVC_CHECK",
	"DISABLE_SVC_CHECK",
	"DISABLE_HOST_SVC_CHECKS",
	"ENABLE_HOSTGROUP_SVC_NOTIFICATIONS",
	"DISABLE_SERVICEGROUP_HOST_CHECKS",
	"SCHEDULE_SVC_CHECK",
	"SCHEDULE_FORCED_HOST_CHECK",
	"SCHEDULE_HOST_SVC_CHECKS",
	"DELAY_HOST_NOTIFICATION",
	"DELAY_SVC_NOTIFICATION",
	"START_OBSESSING_OVER_SVC",
	"SET_HOST_NOTIFICATION_NUMBER",
	"SET_SVC_NOTIFICATION_NUMBER",
	"CLEAR_HOST_FLAPPING_STATE",
	"CLEAR_SVC_FLAPPING_STATE",
	"ENABLE_PASSIVE_SVC_CHECKS",
	"DISABLE_HOST_FLAP_DETECTION",
	"ENABLE_CONTACT_HOST_NOTIFICATIONS",
	"DISABLE_CONTACTGROUP_SVC_NOTIFICATIONS"
};
#define N_ALLOWED (sizeof(allowed_commands) / sizeof(allowed_commands[0]))

static int write_fixture_cfg(void) {
	char line[4096];
	FILE *in = fopen(NAGIOS_FIXTURE_CFG, "r");
	FILE *out = fopen(nagios_cfg, "w");
	if (!in || !out)
		return -1;
	while (fgets(line, sizeof(line), in)) {
		char *eq = strchr(line, '=');
		if (line[0] == '#' || !eq) {
			fputs(line, out);
			continue;
		}
		*eq = '\0';
		if (!strcmp(line, "retain_state_information"))
			fprintf(out, "%s=0\n", line);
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

int main(int argc, char **argv) {
	const char *tmp = getenv("TMPDIR");
	FILE *fp;
	char *buf, *line, *next;
	long n;

	if (argc < 2) {
		fprintf(stderr, "usage: %s <commands-file>\n", argv[0]);
		return 2;
	}
	fp = fopen(argv[1], "rb");
	if (!fp) {
		perror(argv[1]);
		return 2;
	}
	fseek(fp, 0, SEEK_END);
	n = ftell(fp);
	fseek(fp, 0, SEEK_SET);
	if (n < 0)
		n = 0;
	buf = calloc(1, (size_t)n + 1);
	if (!buf || fread(buf, 1, (size_t)n, fp) != (size_t)n) {
		fclose(fp);
		return 2;
	}
	fclose(fp);

	snprintf(tmpdir, sizeof(tmpdir), "%s/nagioscmd.XXXXXX", (tmp && *tmp) ? tmp : "/tmp");
	if (!mkdtemp(tmpdir)) {
		perror("mkdtemp");
		return 2;
	}
	snprintf(nagios_cfg, sizeof(nagios_cfg), "%s/nagios.cfg", tmpdir);
	atexit(cleanup_tmp);
	if (write_fixture_cfg()) {
		perror("writing fixture config");
		return 2;
	}

	/* as base/nagios.c does for -v */
	reset_variables();
	if (read_main_config_file(nagios_cfg) != OK || read_all_object_data(nagios_cfg) != OK ||
	    pre_flight_check() != OK) {
		fprintf(stderr, "fixture config failed to load\n");
		return 2;
	}
	init_event_queue();
	initialize_comment_data();
	initialize_downtime_data();

#if defined(MACRO_MODE)
	{
		nagios_macros mac;
		host *hst = find_host("host1");
		service *svc = find_service("host1", "svc");
		char *expanded = NULL;
		memset(&mac, 0, sizeof(mac));
		if (hst)
			grab_host_macros_r(&mac, hst);
		if (svc)
			grab_service_macros_r(&mac, svc);
		if (n > 0) {
			process_macros_r(&mac, buf + 1, &expanded, (unsigned char)buf[0] &
			                 (STRIP_ILLEGAL_MACRO_CHARS | ESCAPE_MACRO_CHARS | URL_ENCODE_MACRO_CHARS));
			if (expanded)
				puts(expanded);
			free(expanded);
		}
		clear_volatile_macros_r(&mac);
		(void)line; (void)next;
	}
#elif defined(CHECK_RESULT_FILE_MODE)
	{
		char crpath[PATH_MAX + 32];
		FILE *cf;
		snprintf(crpath, sizeof(crpath), "%s/cfuzzinput", tmpdir);
		cf = fopen(crpath, "wb");
		if (!cf || fwrite(buf, 1, (size_t)n, cf) != (size_t)n) {
			perror(crpath);
			return 2;
		}
		fclose(cf);
		process_check_result_file(crpath);
		(void)line; (void)next;
	}
#else
	for (line = buf; line && *line; line = next) {
		char *cmd = NULL;
		next = strchr(line, '\n');
		if (next)
			*next++ = '\0';
		if (asprintf(&cmd, "[%lu] %s;%s", (unsigned long)time(NULL),
		             allowed_commands[(unsigned char)line[0] % N_ALLOWED], line + 1) < 0)
			break;
		process_external_command1(cmd);
		free(cmd);
	}
#endif
	free(buf);
	return 0;
}
