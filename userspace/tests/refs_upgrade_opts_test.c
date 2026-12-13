// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_upgrade_opts_test.c - refs-upgrade's command line and step table
 * (spec 043 T001 to T003, T017, T019, T020): every flag alone and
 * combined, the hidden options absent from --help, the refused targets with
 * the step list, the step table against FR-017 to FR-019 field by field,
 * the gate naming the open gaps, the decision on synthetic values (T008,
 * T009) and the census refusal text (T012). Userspace only; invented data.
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_upgrade.h"

static int parse(struct refs_upg_opts *o, char *err, size_t errlen, int n,
		 const char **args)
{
	const char *argv[32];
	int i;

	argv[0] = "refs-upgrade";
	for (i = 0; i < n; i++)
		argv[1 + i] = args[i];
	argv[n + 1] = NULL;
	return refs_upg_opts_parse(n + 1, (char *const *)argv, o, err, errlen);
}

static int parse_list(struct refs_upg_opts *o, char *err, size_t errlen, ...)
{
	const char *args[28];
	const char *a;
	va_list ap;
	int n = 0;

	va_start(ap, errlen);
	while (n < 28 && (a = va_arg(ap, const char *)))
		args[n++] = a;
	va_end(ap);
	return parse(o, err, errlen, n, args);
}

#define PARSE(o, err, ...) parse_list(&(o), err, sizeof(err), __VA_ARGS__, NULL)

static void opts_basic(struct kunit *test)
{
	struct refs_upg_opts o;
	char err[1024];

	KUNIT_ASSERT_EQ(test, PARSE(o, err, "--to", "3.14", "disk.img"), 0);
	KUNIT_EXPECT_EQ(test, o.to, 14);
	KUNIT_EXPECT_TRUE(test, !strcmp(o.target, "disk.img"));
	KUNIT_EXPECT_FALSE(test, o.check);
	KUNIT_EXPECT_FALSE(test, o.yes);
	KUNIT_EXPECT_FALSE(test, o.quiet);
	KUNIT_EXPECT_FALSE(test, o.no_check);
	KUNIT_EXPECT_EQ(test, o.partition, 0);
	KUNIT_EXPECT_EQ(test, o.stop_after, 0);
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "--to=3.7", "disk.img"), 0);
	KUNIT_EXPECT_EQ(test, o.to, 7);
}

static void opts_every_flag(struct kunit *test)
{
	struct refs_upg_opts o;
	char err[1024];

	KUNIT_ASSERT_EQ(test, PARSE(o, err, "-n", "--to", "3.7", "x"), 0);
	KUNIT_EXPECT_TRUE(test, o.check);
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "--check", "--to", "3.7", "x"), 0);
	KUNIT_EXPECT_TRUE(test, o.check);
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "-y", "--to", "3.7", "x"), 0);
	KUNIT_EXPECT_TRUE(test, o.yes);
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "--yes", "--to", "3.7", "x"), 0);
	KUNIT_EXPECT_TRUE(test, o.yes);
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "-q", "--to", "3.7", "x"), 0);
	KUNIT_EXPECT_TRUE(test, o.quiet);
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "--no-check", "--to", "3.7", "x"), 0);
	KUNIT_EXPECT_TRUE(test, o.no_check);
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "--partition", "2", "--to", "3.7", "x"), 0);
	KUNIT_EXPECT_EQ(test, o.partition, 2);
	/* combined, one dash */
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "-nyq", "--to", "3.14", "x"), 0);
	KUNIT_EXPECT_TRUE(test, o.check && o.yes && o.quiet);
	/* the target after -- may start with a dash */
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "--to", "3.14", "--", "-img"), 0);
	KUNIT_EXPECT_TRUE(test, !strcmp(o.target, "-img"));
	/* help and version need nothing else */
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "--help"), 0);
	KUNIT_EXPECT_TRUE(test, o.help);
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "-h"), 0);
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "--version"), 0);
	KUNIT_EXPECT_TRUE(test, o.version);
}

static void opts_refused(struct kunit *test)
{
	static const char *const bad[] = {
		"3.2", "3.3", "3.5", "3.6", "3.8", "3.9", "3.10", "3.11",
		"3.12", "3.13", "3.15", "3.14.0", "14", "3.4", "3.1", "", "3.07",
	};
	struct refs_upg_opts o;
	char err[1024];
	size_t i;

	for (i = 0; i < ARRAY_SIZE(bad); i++) {
		KUNIT_EXPECT_EQ(test, PARSE(o, err, "--to", bad[i], "x"),
				REFS_UPG_EXIT_USAGE);
		KUNIT_EXPECT_NOT_NULL(test, strstr(err, "U1 3.4 to 3.7 (Server 2022)"));
		KUNIT_EXPECT_NOT_NULL(test, strstr(err, "U2 3.4 to 3.14 (Server 2025)"));
		KUNIT_EXPECT_NOT_NULL(test, strstr(err, "U3 3.7 to 3.14 (Server 2025)"));
	}
	/* no --to: the steps are listed, no default */
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "x"), REFS_UPG_EXIT_USAGE);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "--to is required"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "U3 3.7 to 3.14 (Server 2025)"));
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "--to", "3.7"), REFS_UPG_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "--to", "3.7", "a", "b"),
			REFS_UPG_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "--to", "3.7", "--to", "3.7", "a"),
			REFS_UPG_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "--to"), REFS_UPG_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-x", "--to", "3.7", "a"),
			REFS_UPG_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "--check=1", "--to", "3.7", "a"),
			REFS_UPG_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "--partition", "0", "--to", "3.7", "a"),
			REFS_UPG_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "--partition", "-1", "--to", "3.7", "a"),
			REFS_UPG_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "-n", "--stop-after", "3", "--to",
				    "3.7", "a"), REFS_UPG_EXIT_USAGE);
}

static void opts_hidden(struct kunit *test)
{
	struct refs_upg_opts o;
	char err[1024];
	static const char *const lines[] = { "1", "3", "4", "5" };
	size_t i;

	for (i = 0; i < ARRAY_SIZE(lines); i++) {
		KUNIT_ASSERT_EQ(test, PARSE(o, err, "--stop-after", lines[i],
					    "--to", "3.14", "x"), 0);
		KUNIT_EXPECT_EQ(test, o.stop_after, lines[i][0] - '0');
	}
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "--stop-after", "2", "--to", "3.14",
				    "x"), REFS_UPG_EXIT_USAGE);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "--stop-after", "6", "--to", "3.14",
				    "x"), REFS_UPG_EXIT_USAGE);
	KUNIT_ASSERT_EQ(test, PARSE(o, err, "--seed", "7", "--time",
				    "133000000000000000", "--to", "3.7", "x"), 0);
	KUNIT_EXPECT_TRUE(test, o.have_seed && o.seed == 7);
	KUNIT_EXPECT_TRUE(test, o.have_time && o.filetime == 133000000000000000ULL);
	KUNIT_EXPECT_EQ(test, PARSE(o, err, "--seed", "0x7", "--to", "3.7", "x"),
			REFS_UPG_EXIT_USAGE);
	/* absent from --help and the usage line */
	KUNIT_EXPECT_NULL(test, strstr(refs_upg_help(), "--seed"));
	KUNIT_EXPECT_NULL(test, strstr(refs_upg_help(), "--time"));
	KUNIT_EXPECT_NULL(test, strstr(refs_upg_help(), "--stop-after"));
	KUNIT_EXPECT_NULL(test, strstr(refs_upg_usage(), "--stop-after"));
	/* every documented option is in --help */
	KUNIT_EXPECT_NOT_NULL(test, strstr(refs_upg_help(), "--to VERSION"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(refs_upg_help(), "--check"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(refs_upg_help(), "--no-check"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(refs_upg_help(), "--partition N"));
}

/* T017: every field of every row against FR-017 to FR-019 */
static void step_table(struct kunit *test)
{
	static const u32 u1_add[] = { 0x1B0, 0x1C0, 0x1D0 };
	static const u32 u2_add[] = { 0x1B0, 0x1C0, 0x1D0, 0x1E0, 0x1F0, 0x200,
				      0xE120, 0xE130, 0xE140 };
	static const u32 u3_add[] = { 0x1E0, 0x1F0, 0x200, 0xE120, 0xE130,
				      0xE140 };
	const struct refs_upg_step *t, *s;
	char list[256];
	size_t n, i;

	t = refs_upg_steps(&n);
	KUNIT_ASSERT_EQ(test, n, 3);
	s = refs_upg_step_find(4, 7);
	KUNIT_ASSERT_TRUE(test, s == &t[0]);
	KUNIT_EXPECT_TRUE(test, !strcmp(s->id, "U1"));
	KUNIT_EXPECT_TRUE(test, !strcmp(s->windows, "Server 2022"));
	KUNIT_EXPECT_TRUE(test, !strcmp(s->src_windows, "Server 2019"));
	KUNIT_EXPECT_EQ(test, s->src_vbr_flags, 0x06);
	KUNIT_EXPECT_EQ(test, s->src_cont_flags, 0x7);
	KUNIT_EXPECT_TRUE(test, s->vbr_both);
	KUNIT_EXPECT_EQ(test, s->ck_form, REFS_WCKPT_FORM_KEEP);
	KUNIT_EXPECT_EQ(test, s->ck_flags, 0x2);
	KUNIT_ASSERT_EQ(test, s->nschema, ARRAY_SIZE(u1_add));
	for (i = 0; i < ARRAY_SIZE(u1_add); i++)
		KUNIT_EXPECT_EQ(test, s->schema_add[i], u1_add[i]);
	KUNIT_EXPECT_FALSE(test, s->obj40);
	/* F-WR-126: the migration, the object roots, row 0x520; log, journal kept */
	KUNIT_EXPECT_TRUE(test, s->cont_migrate);
	KUNIT_EXPECT_FALSE(test, s->cont_words314);
	KUNIT_EXPECT_TRUE(test, s->objroot);
	KUNIT_EXPECT_FALSE(test, s->vi_b0);
	KUNIT_EXPECT_EQ(test, s->log, REFS_UPG_LOG_KEEP);
	KUNIT_EXPECT_EQ(test, s->journal, REFS_UPG_JNL_KEEP);
	KUNIT_EXPECT_EQ(test, s->ngaps, 0);

	s = refs_upg_step_find(4, 14);
	KUNIT_ASSERT_TRUE(test, s == &t[1]);
	KUNIT_EXPECT_TRUE(test, !strcmp(s->id, "U2"));
	KUNIT_EXPECT_TRUE(test, !strcmp(s->windows, "Server 2025"));
	KUNIT_EXPECT_EQ(test, s->src_vbr_flags, 0x06);
	KUNIT_EXPECT_FALSE(test, s->vbr_both);
	KUNIT_EXPECT_EQ(test, s->ck_form, REFS_WCKPT_FORM_314);
	KUNIT_EXPECT_EQ(test, s->ck_flags, 0x2602);
	KUNIT_ASSERT_EQ(test, s->nschema, ARRAY_SIZE(u2_add));
	for (i = 0; i < ARRAY_SIZE(u2_add); i++)
		KUNIT_EXPECT_EQ(test, s->schema_add[i], u2_add[i]);
	/* objects 0x30 and 0x40: Server 2025 makes them (F-WR-126) */
	KUNIT_EXPECT_FALSE(test, s->obj40);
	/* F-WR-126: as U1, the 3.14 words, +0xB0, a new log, the journal restarted */
	KUNIT_EXPECT_TRUE(test, s->cont_migrate);
	KUNIT_EXPECT_TRUE(test, s->cont_words314);
	KUNIT_EXPECT_TRUE(test, s->objroot);
	KUNIT_EXPECT_TRUE(test, s->vi_b0);
	KUNIT_EXPECT_EQ(test, s->log, REFS_UPG_LOG_NEW);
	KUNIT_EXPECT_FALSE(test, s->log_gen_one);
	KUNIT_EXPECT_EQ(test, s->journal, REFS_UPG_JNL_RESTART);
	KUNIT_EXPECT_EQ(test, s->ngaps, 0);

	s = refs_upg_step_find(7, 14);
	KUNIT_ASSERT_TRUE(test, s == &t[2]);
	KUNIT_EXPECT_TRUE(test, !strcmp(s->id, "U3"));
	KUNIT_EXPECT_TRUE(test, !strcmp(s->src_windows, "Server 2022"));
	KUNIT_EXPECT_EQ(test, s->src_vbr_flags, 0x26);
	KUNIT_EXPECT_EQ(test, s->src_cont_flags, 0xF);
	KUNIT_EXPECT_FALSE(test, s->vbr_both);
	KUNIT_EXPECT_EQ(test, s->ck_form, REFS_WCKPT_FORM_314);
	KUNIT_EXPECT_EQ(test, s->ck_flags, 0x2602);
	KUNIT_ASSERT_EQ(test, s->nschema, ARRAY_SIZE(u3_add));
	for (i = 0; i < ARRAY_SIZE(u3_add); i++)
		KUNIT_EXPECT_EQ(test, s->schema_add[i], u3_add[i]);
	KUNIT_EXPECT_FALSE(test, s->obj40);
	/* F-WR-126: migrated already; +0xB0, a new log of generation 1 */
	KUNIT_EXPECT_FALSE(test, s->cont_migrate);
	KUNIT_EXPECT_FALSE(test, s->cont_words314);
	KUNIT_EXPECT_FALSE(test, s->objroot);
	KUNIT_EXPECT_TRUE(test, s->vi_b0);
	KUNIT_EXPECT_EQ(test, s->log, REFS_UPG_LOG_NEW);
	KUNIT_EXPECT_TRUE(test, s->log_gen_one);
	KUNIT_EXPECT_EQ(test, s->journal, REFS_UPG_JNL_KEEP);
	KUNIT_EXPECT_EQ(test, s->ngaps, 0);

	/* no chaining, no other step (FR-005, FR-006) */
	KUNIT_EXPECT_NULL(test, refs_upg_step_find(7, 7));
	KUNIT_EXPECT_NULL(test, refs_upg_step_find(14, 14));
	KUNIT_EXPECT_NULL(test, refs_upg_step_find(3, 14));
	KUNIT_EXPECT_NULL(test, refs_upg_step_find(4, 5));
	KUNIT_EXPECT_NULL(test, refs_upg_step_find(14, 7));
	KUNIT_EXPECT_TRUE(test, refs_upg_target_known(7));
	KUNIT_EXPECT_TRUE(test, refs_upg_target_known(14));
	KUNIT_EXPECT_FALSE(test, refs_upg_target_known(13));
	refs_upg_steps_from(4, list, sizeof(list));
	KUNIT_EXPECT_TRUE(test, !strcmp(list, "3.7 (Server 2022), 3.14 (Server 2025)"));
	refs_upg_steps_from(7, list, sizeof(list));
	KUNIT_EXPECT_TRUE(test, !strcmp(list, "3.14 (Server 2025)"));
	refs_upg_steps_from(14, list, sizeof(list));
	KUNIT_EXPECT_TRUE(test, !strcmp(list, "none"));
}

/*
 * T019: every step runs in a shipped build since F-WR-126; a step with an
 * open gap is refused naming it, also in a test build without a marked
 * volume
 */
static void ready_gate(struct kunit *test)
{
	static const struct refs_upg_gap gap[] = {
		{ .id = "G-99", .what = "an invented gap" },
	};
	const struct refs_upg_step *t;
	struct refs_upg_step g;
	char err[1024];
	size_t n, i;

	refs_upg_testvals_disable();
	t = refs_upg_steps(&n);
	for (i = 0; i < n; i++)
		KUNIT_EXPECT_EQ(test, refs_upg_ready(&t[i], NULL, err, sizeof(err)),
				0);
	g = t[0];
	g.gaps = gap;
	g.ngaps = ARRAY_SIZE(gap);
	KUNIT_EXPECT_EQ(test, refs_upg_ready(&g, NULL, err, sizeof(err)),
			-EOPNOTSUPP);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "not supported yet"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "nothing was written"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "G-99"));
	refs_upg_testvals_enable();
	KUNIT_EXPECT_EQ(test, refs_upg_ready(&g, NULL, err, sizeof(err)),
			-EOPNOTSUPP);
	refs_upg_testvals_disable();
}

static void fill_source(struct refs_upg_class *c, u8 minor)
{
	memset(c, 0, sizeof(*c));
	c->vbr_minor = minor;
	c->vbr_flags = minor == 4 ? 0x06 : 0x26;
	c->bak_minor = minor;
	c->bak_flags = c->vbr_flags;
	c->newest = 0;
	c->ck[0] = (struct refs_upg_ckinfo){ .valid = true, .lcn = 0x40,
		.clock = 2, .minor = minor, .self_off = 0xD0, .ref_size = 0x68,
		.flags = 0x2, .pl_off = 0x680, .pl_len = 0x20 };
	c->ck[1] = c->ck[0];
	c->ck[1].lcn = 0x80;
	c->ck[1].clock = 1;
	c->have_cont = true;
	c->cont_flags = minor == 4 ? 0x7 : 0xF;
	c->log_poff = 0x38;
}

static void set_target(struct refs_upg_ckinfo *k, const struct refs_upg_step *s)
{
	k->minor = s->to;
	k->flags = s->ck_flags;
	if (s->ck_form == REFS_WCKPT_FORM_314) {
		k->self_off = 0xE8;
		k->ref_size = 0x30;
		k->pl_off = 0x388;
	}
}

/* T008: the source form and each refusal of FR-011, on synthetic values */
static void decide_source(struct refs_upg_class *c, struct kunit *test,
			  u8 minor, u8 to, enum refs_upg_why why)
{
	refs_upg_decide(c, to);
	KUNIT_EXPECT_EQ(test, c->why, why);
	if (why == REFS_UPG_WHY_NONE)
		KUNIT_EXPECT_EQ(test, c->state, REFS_UPG_SOURCE);
	else
		KUNIT_EXPECT_EQ(test, c->state, REFS_UPG_OTHER);
}

static void decide_refusals(struct kunit *test)
{
	struct refs_upg_class c;
	u8 m;

	fill_source(&c, 4);
	decide_source(&c, test, 4, 7, REFS_UPG_WHY_NONE);
	fill_source(&c, 4);
	decide_source(&c, test, 4, 14, REFS_UPG_WHY_NONE);
	fill_source(&c, 7);
	decide_source(&c, test, 7, 14, REFS_UPG_WHY_NONE);
	/* 0x80: Windows' pending mark */
	fill_source(&c, 7);
	c.vbr_flags = 0xA6;
	decide_source(&c, test, 7, 14, REFS_UPG_WHY_MARKED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(c.text, "Server 2025"));
	/* the 3.14 driver's checkpoint, and its objects */
	fill_source(&c, 4);
	c.ck[1].self_off = 0xE8;
	decide_source(&c, test, 4, 14, REFS_UPG_WHY_DRIVER314);
	fill_source(&c, 7);
	c.obj40 = true;
	decide_source(&c, test, 7, 14, REFS_UPG_WHY_DRIVER314);
	fill_source(&c, 4);
	c.obj30 = true;
	decide_source(&c, test, 4, 7, REFS_UPG_WHY_DRIVER314);
	/* a 3.1 or 3.2 origin, and 3.4 that Server 2022 upgraded */
	fill_source(&c, 4);
	c.vbr_flags = 0x0A;
	decide_source(&c, test, 4, 14, REFS_UPG_WHY_FROM31);
	fill_source(&c, 7);
	c.vbr_flags = 0x06;
	decide_source(&c, test, 7, 14, REFS_UPG_WHY_UP34);
	KUNIT_EXPECT_NOT_NULL(test, strstr(c.text, "G-10"));
	/* values the allow-list does not know */
	fill_source(&c, 4);
	c.vbr_flags = 0x46;
	decide_source(&c, test, 4, 14, REFS_UPG_WHY_VALUE);
	fill_source(&c, 4);
	c.vbr_csum_type = 2;
	decide_source(&c, test, 4, 14, REFS_UPG_WHY_VALUE);
	fill_source(&c, 4);
	c.ck[0].flags = 0x12;
	decide_source(&c, test, 4, 14, REFS_UPG_WHY_VALUE);
	fill_source(&c, 4);
	c.cont_flags = 0xF;
	decide_source(&c, test, 4, 14, REFS_UPG_WHY_VALUE);
	fill_source(&c, 7);
	c.log_poff = 0x40;
	decide_source(&c, test, 7, 14, REFS_UPG_WHY_VALUE);
	fill_source(&c, 7);
	c.ck[0].pl_off = 0x700;
	decide_source(&c, test, 7, 14, REFS_UPG_WHY_VALUE);
	/* versions with no step: 3.1 to 3.3, 3.5 to 3.13, 3.14 down */
	for (m = 1; m <= 13; m++) {
		if (m == 4 || m == 7)
			continue;
		fill_source(&c, m);
		decide_source(&c, test, m, 14, REFS_UPG_WHY_NOSTEP);
		KUNIT_EXPECT_NOT_NULL(test, strstr(c.text, "no step from"));
	}
	fill_source(&c, 7);
	decide_source(&c, test, 7, 7, REFS_UPG_WHY_NATIVE);
	fill_source(&c, 14);
	c.vbr_flags = 0x66;
	decide_source(&c, test, 14, 7, REFS_UPG_WHY_NOSTEP);
	KUNIT_EXPECT_NOT_NULL(test, strstr(c.text, "no step from 3.14 to 3.7"));
}

/* T009: the half-done states and the result, only with the step's marks */
static void decide_states(struct kunit *test)
{
	const struct refs_upg_step *t;
	struct refs_upg_class c;
	size_t n, i;

	t = refs_upg_steps(&n);
	for (i = 0; i < n; i++) {
		const struct refs_upg_step *s = &t[i];
		u8 bak = s->vbr_both ? s->to : s->from;

		/* after line 3 */
		fill_source(&c, s->from);
		c.vbr_minor = s->to;
		c.bak_minor = bak;
		refs_upg_decide(&c, s->to);
		KUNIT_EXPECT_EQ(test, c.state, REFS_UPG_HALF_VBR);
		KUNIT_EXPECT_TRUE(test, c.step == s);
		/* after line 4: the newest is the target's */
		fill_source(&c, s->from);
		c.vbr_minor = s->to;
		c.bak_minor = bak;
		set_target(&c.ck[0], s);
		c.ck[0].clock = 3;
		refs_upg_decide(&c, s->to);
		KUNIT_EXPECT_EQ(test, c.state, REFS_UPG_HALF_CK);
		/* line 5 torn: the older copy does not parse */
		c.ck[1].valid = false;
		refs_upg_decide(&c, s->to);
		KUNIT_EXPECT_EQ(test, c.state, REFS_UPG_HALF_CK);
		/* the result: the new log, the migrated container table */
		fill_source(&c, s->from);
		c.vbr_minor = s->to;
		c.bak_minor = bak;
		set_target(&c.ck[0], s);
		set_target(&c.ck[1], s);
		if (s->log == REFS_UPG_LOG_NEW)
			c.log_poff = 0x40;
		if (s->cont_migrate)
			c.cont_flags = 0xF;
		refs_upg_decide(&c, s->to);
		KUNIT_EXPECT_EQ(test, c.state, REFS_UPG_TARGET);
		/* not the result without them */
		if (s->log == REFS_UPG_LOG_NEW) {
			c.log_poff = 0x38;
			refs_upg_decide(&c, s->to);
			KUNIT_EXPECT_EQ(test, c.state, REFS_UPG_OTHER);
			c.log_poff = 0x40;
		}
		if (s->cont_migrate) {
			c.cont_flags = 0x7;
			refs_upg_decide(&c, s->to);
			KUNIT_EXPECT_EQ(test, c.state, REFS_UPG_OTHER);
			c.cont_flags = 0xF;
		}
		refs_upg_decide(&c, s->to);
		KUNIT_EXPECT_EQ(test, c.state, REFS_UPG_TARGET);
		/* a backup VBR no run of ours leaves */
		c.bak_minor = s->vbr_both ? s->from : s->to;
		refs_upg_decide(&c, s->to);
		KUNIT_EXPECT_EQ(test, c.state, REFS_UPG_OTHER);
	}
	/* U1 before line 3's flush: either backup */
	fill_source(&c, 4);
	c.vbr_minor = 7;
	refs_upg_decide(&c, 7);
	KUNIT_EXPECT_EQ(test, c.state, REFS_UPG_HALF_VBR);
	/* VBR 3.14 with a 3.7 backup and 3.4 checkpoints: no run makes it */
	fill_source(&c, 4);
	c.vbr_minor = 14;
	c.bak_minor = 7;
	refs_upg_decide(&c, 14);
	KUNIT_EXPECT_EQ(test, c.state, REFS_UPG_OTHER);
	KUNIT_EXPECT_EQ(test, c.why, REFS_UPG_WHY_MIXED);
	/* the newest of the target form, the older of another step's source */
	fill_source(&c, 4);
	c.vbr_minor = 14;
	set_target(&c.ck[0], refs_upg_step_find(4, 14));
	c.ck[1].minor = 7;
	c.vbr_flags = 0x06;
	refs_upg_decide(&c, 14);
	KUNIT_EXPECT_EQ(test, c.state, REFS_UPG_OTHER);
	/* no valid checkpoint at all */
	fill_source(&c, 4);
	c.newest = -1;
	refs_upg_decide(&c, 14);
	KUNIT_EXPECT_EQ(test, c.state, REFS_UPG_OTHER);
}

/* T012: the refusal names the feature and the number of files */
static void census_text(struct kunit *test)
{
	struct refs_upg_census c = {};
	char err[1024];

	KUNIT_EXPECT_EQ(test, refs_upg_census_text(&c, err, sizeof(err)), 0);
	c.reparse = 12;
	KUNIT_EXPECT_EQ(test, refs_upg_census_text(&c, err, sizeof(err)),
			REFS_UPG_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "not supported yet: 12 files with reparse points"));
	c.ea = 1;
	c.efs = 2;
	c.snapshot = 3;
	c.schema = 4;
	KUNIT_EXPECT_EQ(test, refs_upg_census_text(&c, err, sizeof(err)),
			REFS_UPG_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "1 files with extended attributes"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "2 files with EFS encryption"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "3 files with stream snapshots"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "4 files with records of another version"));
}

static struct kunit_case refs_upgrade_opts_test_cases[] = {
	KUNIT_CASE(opts_basic),
	KUNIT_CASE(opts_every_flag),
	KUNIT_CASE(opts_refused),
	KUNIT_CASE(opts_hidden),
	KUNIT_CASE(step_table),
	KUNIT_CASE(ready_gate),
	KUNIT_CASE(decide_refusals),
	KUNIT_CASE(decide_states),
	KUNIT_CASE(census_text),
	{}
};

static struct kunit_suite refs_upgrade_opts_test_suite = {
	.name = "refs_upgrade_opts",
	.test_cases = refs_upgrade_opts_test_cases,
};

kunit_test_suite(refs_upgrade_opts_test_suite);
