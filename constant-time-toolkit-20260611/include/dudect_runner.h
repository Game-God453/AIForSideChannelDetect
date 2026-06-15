/*
 * dudect_runner.h - 统一的 constant-time 测试运行器
 *
 * 每个测试 .c 文件需先定义 DUDECT_IMPLEMENTATION 并 #include dudect.h，
 * 再实现 do_one_computation() 与 prepare_inputs()，最后 #include 本头文件。
 */

#ifndef DUDECT_RUNNER_H
#define DUDECT_RUNNER_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    const char *test_id;
    const char *library;       /* openssl | mbedtls */
    const char *category;      /* block | hash | lightweight */
    const char *algorithm;
    const char *target_api;
    const char *secret_field;  /* key | hmac_key | nonce | ... */
    const char *class0_desc;
    const char *class1_desc;
    const char *leak_hypothesis;
    size_t chunk_size;
    size_t number_measurements;
    int max_rounds;            /* 0 = 无上限，直到有结论 */
} dudect_test_meta_t;

static int env_int_or_default(const char *name, int default_value) {
    const char *value = getenv(name);
    if (value == NULL || value[0] == '\0') {
        return default_value;
    }
    return atoi(value);
}

static void print_test_banner(const dudect_test_meta_t *meta) {
    printf("=== Constant-Time Test: %s ===\n", meta->test_id);
    printf("Library  : %s\n", meta->library);
    printf("Category : %s\n", meta->category);
    printf("Algorithm: %s\n", meta->algorithm);
    printf("Target   : %s\n", meta->target_api);
    printf("Secret   : %s\n", meta->secret_field);
    printf("Class 0  : %s\n", meta->class0_desc);
    printf("Class 1  : %s\n", meta->class1_desc);
    printf("Hypothesis: %s\n\n", meta->leak_hypothesis);
}

static const char *state_to_string(dudect_state_t state) {
    switch (state) {
    case DUDECT_LEAKAGE_FOUND:
        return "leakage_found";
    case DUDECT_NO_LEAKAGE_EVIDENCE_YET:
    default:
        return "no_leakage_evidence_yet";
    }
}

static const char *verdict_for(dudect_state_t state, int stopped_by_round_limit) {
    if (state == DUDECT_LEAKAGE_FOUND) {
        return "NOT_CONSTANT_TIME";
    }
    if (stopped_by_round_limit) {
        return "INCONCLUSIVE";
    }
    return "NO_LEAKAGE_DETECTED";
}

static const char *state_for(dudect_state_t state, int stopped_by_round_limit) {
    if (state == DUDECT_LEAKAGE_FOUND) {
        return "leakage_found";
    }
    if (stopped_by_round_limit) {
        return "budget_exhausted";
    }
    return "no_leakage_evidence_yet";
}

static void print_json_result(const dudect_test_meta_t *meta, dudect_state_t state,
                              int rounds, int stopped_by_round_limit) {
    printf("DUDECT_JSON:{\"test_id\":\"%s\",\"library\":\"%s\",\"category\":\"%s\","
           "\"algorithm\":\"%s\",\"target_api\":\"%s\",\"secret_field\":\"%s\","
           "\"class0\":\"%s\",\"class1\":\"%s\",\"state\":\"%s\",\"verdict\":\"%s\","
           "\"rounds\":%d,\"measurements_per_round\":%zu,\"round_limit_hit\":%s}\n",
           meta->test_id, meta->library, meta->category, meta->algorithm,
           meta->target_api, meta->secret_field, meta->class0_desc, meta->class1_desc,
           state_for(state, stopped_by_round_limit),
           verdict_for(state, stopped_by_round_limit),
           rounds, meta->number_measurements,
           stopped_by_round_limit ? "true" : "false");
}

static int run_dudect_test(const dudect_test_meta_t *meta) {
    dudect_config_t config = {
        .chunk_size = meta->chunk_size,
        .number_measurements = (size_t)env_int_or_default("DUDECT_MEASUREMENTS",
                                                          (int)meta->number_measurements),
    };

    int max_rounds = env_int_or_default("DUDECT_MAX_ROUNDS", meta->max_rounds);
    int emit_json = env_int_or_default("DUDECT_JSON", 1);

    print_test_banner(meta);

    dudect_ctx_t ctx;
    if (dudect_init(&ctx, &config) != 0) {
        fprintf(stderr, "[ERROR] dudect_init failed\n");
        return 2;
    }

    dudect_state_t state = DUDECT_NO_LEAKAGE_EVIDENCE_YET;
    int rounds = 0;
    int stopped_by_round_limit = 0;

    while (state == DUDECT_NO_LEAKAGE_EVIDENCE_YET) {
        rounds++;
        state = dudect_main(&ctx);
        if (max_rounds > 0 && rounds >= max_rounds) {
            stopped_by_round_limit = 1;
            break;
        }
    }

    dudect_free(&ctx);

    if (emit_json) {
        print_json_result(meta, state, rounds, stopped_by_round_limit);
    }

    if (state == DUDECT_LEAKAGE_FOUND) {
        printf("\n[RESULT] LEAKAGE DETECTED: secret-dependent timing variation found.\n");
        printf("         (dudect |t| > 10, 很可能存在与秘密相关的时序差异)\n");
        return 1;
    }

    if (stopped_by_round_limit) {
        printf("\n[RESULT] INCONCLUSIVE: 已达轮数上限 (%d)，尚未达到 dudect 判定阈值 (|t|>10)。\n", max_rounds);
        printf("         这不等于“无漏洞”，只是本轮预算内证据不足。可加大轮数或去掉上限重跑。\n");
        return 0;
    }

    printf("\n[RESULT] No leakage detected: dudect 在足够测量后仍未发现 |t|>10 的证据。\n");
    return 0;
}

#endif /* DUDECT_RUNNER_H */
