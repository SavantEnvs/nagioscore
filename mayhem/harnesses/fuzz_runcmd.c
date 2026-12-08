/*
 * runcmd_cmd2strv() (lib/runcmd.c): the shell-like tokenizer that splits every
 * check / notification / event-handler command line (after macro expansion,
 * so it carries plugin output and external-command arguments) into argv.
 * The argv array is sized exactly as runcmd_open() sizes it. No state kept.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "libnagios.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	char *cmd;
	char **argv;
	int argc = 0;

	if (size > 1 << 16)
		return -1;
	cmd = malloc(size + 1);
	if (!cmd)
		return 0;
	memcpy(cmd, data, size);
	cmd[size] = '\0';
	/* runcmd_open(): argv = calloc((cmdlen / 2) + 5, sizeof(char *)) */
	argv = calloc((strlen(cmd) / 2) + 5, sizeof(char *));
	if (argv) {
		runcmd_cmd2strv(cmd, &argc, argv);
		/* argv[0] is the parsed argument buffer once allocated (argv is calloc'ed) */
		free(argv[0]);
		free(argv);
	}
	free(cmd);
	return 0;
}
