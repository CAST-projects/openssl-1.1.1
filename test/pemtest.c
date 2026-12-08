/*
 * Copyright 2017-2023 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the OpenSSL license (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "testutil.h"
#include "internal/nelem.h"

typedef struct {
    const char *raw;
    const char *encoded;
} TESTDATA;

static TESTDATA b64_pem_data[] = {
    { "hello world",
      "aGVsbG8gd29ybGQ=" },
    { "a very ooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooong input",
      "YSB2ZXJ5IG9vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29uZyBpbnB1dA==" }
};

static const char *pemtype = "PEMTESTDATA";

/* PEM file with at least one certificate, for the PEM_X509_INFO tests */
static const char *file = NULL;

static int test_b64(int idx)
{
    BIO *b = BIO_new(BIO_s_mem());
    char *name = NULL, *header = NULL;
    unsigned char *data = NULL;
    long len;
    int ret = 0;
    const char *raw = b64_pem_data[idx].raw;
    const char *encoded = b64_pem_data[idx].encoded;

    if (!TEST_ptr(b)
        || !TEST_true(BIO_printf(b, "-----BEGIN %s-----\n", pemtype))
        || !TEST_true(BIO_printf(b, "%s\n", encoded))
        || !TEST_true(BIO_printf(b, "-----END %s-----\n", pemtype))
        || !TEST_true(PEM_read_bio_ex(b, &name, &header, &data, &len,
                                      PEM_FLAG_ONLY_B64)))
        goto err;
    if (!TEST_int_eq(memcmp(pemtype, name, strlen(pemtype)), 0)
        || !TEST_int_eq(len, strlen(raw))
        || !TEST_int_eq(memcmp(data, raw, strlen(raw)), 0))
        goto err;
    ret = 1;
 err:
    BIO_free(b);
    OPENSSL_free(name);
    OPENSSL_free(header);
    OPENSSL_free(data);
    return ret;
}

static int test_invalid(void)
{
    BIO *b = BIO_new(BIO_s_mem());
    char *name = NULL, *header = NULL;
    unsigned char *data = NULL;
    long len;
    const char *encoded = b64_pem_data[0].encoded;

    if (!TEST_ptr(b)
        || !TEST_true(BIO_printf(b, "-----BEGIN %s-----\n", pemtype))
        || !TEST_true(BIO_printf(b, "%c%s\n", '\t', encoded))
        || !TEST_true(BIO_printf(b, "-----END %s-----\n", pemtype))
        /* Expected to fail due to non-base64 character */
        || TEST_true(PEM_read_bio_ex(b, &name, &header, &data, &len,
                                     PEM_FLAG_ONLY_B64))) {
        BIO_free(b);
        return 0;
    }
    BIO_free(b);
    OPENSSL_free(name);
    OPENSSL_free(header);
    OPENSSL_free(data);
    return 1;
}

static int test_empty_payload(void)
{
    BIO *b;
    static char *emptypay =
        "-----BEGIN CERTIFICATE-----\n"
        "-\n" /* Base64 EOF character */
        "-----END CERTIFICATE-----";
    char *name = NULL, *header = NULL;
    unsigned char *data = NULL;
    long len;
    int ret = 0;

    b = BIO_new_mem_buf(emptypay, strlen(emptypay));
    if (!TEST_ptr(b))
        return 0;

    /* Expected to fail because the payload is empty */
    if (!TEST_false(PEM_read_bio_ex(b, &name, &header, &data, &len, 0)))
        goto err;

    ret = 1;
 err:
    OPENSSL_free(name);
    OPENSSL_free(header);
    OPENSSL_free(data);
    BIO_free(b);
    return ret;
}

/*
 * Counts the X509 objects that were tagged via X509_set_ex_data() and have
 * since been freed, i.e. whose last reference was dropped.
 */
static int x509_ex_idx = -1;
static int tagged_freed;

static void tagged_free_cb(void *parent, void *ptr, CRYPTO_EX_DATA *ad,
    int idx, long argl, void *argp)
{
    if (ptr != NULL)
        (*(int *)argp)++;
}

/*
 * Build the PEM input for one append test:
 *
 * 0: a single malformed certificate (valid PEM armour, invalid DER)
 * 1: the contents of |file|, then a malformed certificate
 * 2: the contents of |file| only
 */
static BIO *append_input(int idx)
{
    static const char malformed[] = "-----BEGIN CERTIFICATE-----\n"
                                    "MAA=\n"
                                    "-----END CERTIFICATE-----\n";
    BIO *mem = NULL, *in = NULL;
    char buf[4096];
    int n;

    if (!TEST_ptr(mem = BIO_new(BIO_s_mem())))
        return NULL;
    if (idx != 0) {
        if (!TEST_ptr(in = BIO_new_file(file, "r")))
            goto err;
        while ((n = BIO_read(in, buf, sizeof(buf))) > 0)
            if (!TEST_int_eq(BIO_write(mem, buf, n), n))
                goto err;
        BIO_free(in);
        in = NULL;
    }
    if (idx != 2 && !TEST_int_gt(BIO_puts(mem, malformed), 0))
        goto err;
    return mem;
err:
    BIO_free(in);
    BIO_free(mem);
    return NULL;
}

/*
 * Appending to a caller-owned stack must leave the entries that were already
 * in the stack alone when the append fails, and must roll back any entries
 * added by the failed call.
 *
 * To check that the pre-existing entries are not freed, the test holds an
 * extra reference on the first certificate in the stack.  After the call the
 * stack must still own its reference, so dropping ours must not free the
 * certificate, and freeing the stack afterwards must.
 */
static int test_PEM_X509_INFO_read_bio_append(int idx)
{
    BIO *in = NULL, *mem = NULL;
    STACK_OF(X509_INFO) *sk = NULL, *ret;
    X509 *held = NULL;
    int i, n0, tagged = 0, ok = 0;
    int expect_ok = (idx == 2);

    tagged_freed = 0;
    if (!TEST_ptr(in = BIO_new_file(file, "r"))
        || !TEST_ptr(sk = PEM_X509_INFO_read_bio(in, NULL, NULL, "")))
        goto err;
    n0 = sk_X509_INFO_num(sk);

    /* Hold a tagged reference on the first certificate, if there is one. */
    for (i = 0; i < n0; i++) {
        X509_INFO *it = sk_X509_INFO_value(sk, i);

        if (it->x509 != NULL) {
            held = it->x509;
            if (!TEST_true(X509_up_ref(held))
                || !TEST_true(X509_set_ex_data(held, x509_ex_idx, held)))
                goto err;
            tagged = 1;
            break;
        }
    }

    if (!TEST_ptr(mem = append_input(idx)))
        goto err;
    ret = PEM_X509_INFO_read_bio(mem, sk, NULL, "");

    if (expect_ok) {
        if (!TEST_ptr_eq(ret, sk)
            || !TEST_int_eq(sk_X509_INFO_num(sk), 2 * n0))
            goto err;
    } else {
        if (!TEST_ptr_null(ret)
            || !TEST_int_eq(sk_X509_INFO_num(sk), n0))
            goto err;
    }

    if (tagged) {
        /* Our reference must not have been the stack's last one. */
        X509_free(held);
        held = NULL;
        if (!TEST_int_eq(tagged_freed, 0))
            goto err;
    }
    sk_X509_INFO_pop_free(sk, X509_INFO_free);
    sk = NULL;
    if (tagged && !TEST_int_eq(tagged_freed, 1))
        goto err;
    ok = 1;
err:
    X509_free(held);
    sk_X509_INFO_pop_free(sk, X509_INFO_free);
    BIO_free(in);
    BIO_free(mem);
    return ok;
}


int setup_tests(void)
{
    ADD_ALL_TESTS(test_b64, OSSL_NELEM(b64_pem_data));
    ADD_TEST(test_invalid);
    ADD_TEST(test_empty_payload);
    if (!TEST_ptr(file = test_get_argument(0)))
        return 0;
    x509_ex_idx = X509_get_ex_new_index(0, &tagged_freed, NULL, NULL,
                                        tagged_free_cb);
    if (!TEST_int_ge(x509_ex_idx, 0))
        return 0;
    ADD_ALL_TESTS(test_PEM_X509_INFO_read_bio_append, 3);
    return 1;
}
