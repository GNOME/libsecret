
#include "config.h"

#undef G_DISABLE_ASSERT

#include "egg/egg-testing.h"
#include "secret-backend.h"
#include "secret-file-backend.h"
#include "secret-file-collection.h"
#include "secret-retrievable.h"
#include "secret-schema.h"

#include <stdlib.h>

typedef struct {
	gchar *directory;
	GMainLoop *loop;
	SecretFileCollection *collection;
} Test;

static void
on_new_async (GObject *source_object,
	      GAsyncResult *result,
	      gpointer user_data)
{
	Test *test = user_data;
	GObject *object;
	GError *error = NULL;

	object = g_async_initable_new_finish (G_ASYNC_INITABLE (source_object),
					      result,
					      &error);
	test->collection = SECRET_FILE_COLLECTION (object);
	g_main_loop_quit (test->loop);
	g_assert_no_error (error);
}

static void
setup (Test *test,
       gconstpointer data)
{
	GFile *file;
	gchar *path;
	SecretValue *password;
	gchar *fixture = NULL;

	if (data != NULL)
		fixture = g_build_filename (SRCDIR, "libsecret", "fixtures", data, NULL);
	test->directory = egg_tests_create_scratch_directory (fixture, NULL);
	g_free (fixture);

	test->loop = g_main_loop_new (NULL, TRUE);

	path = g_build_filename (test->directory, "default.keyring", NULL);
	file = g_file_new_for_path (path);
	g_free (path);

	password = secret_value_new ("password", -1, "text/plain");

	g_async_initable_new_async (SECRET_TYPE_FILE_COLLECTION,
				    G_PRIORITY_DEFAULT,
				    NULL,
				    on_new_async,
				    test,
				    "file", file,
				    "password", password,
				    NULL);

	g_object_unref (file);
	secret_value_unref (password);

	g_main_loop_run (test->loop);
}

static void
teardown (Test *test,
          gconstpointer unused)
{
	egg_tests_remove_scratch_directory (test->directory);
	g_free (test->directory);

	g_clear_object (&test->collection);
	g_main_loop_unref (test->loop);
}

static void
test_init (Test *test,
	   gconstpointer unused)
{
}

static void
test_replace (Test *test,
	      gconstpointer unused)
{
	GHashTable *attributes;
	SecretValue *value;
	GError *error = NULL;
	gboolean ret;

	attributes = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
	g_hash_table_insert (attributes, g_strdup ("foo"), g_strdup ("a"));
	g_hash_table_insert (attributes, g_strdup ("bar"), g_strdup ("b"));
	g_hash_table_insert (attributes, g_strdup ("baz"), g_strdup ("c"));

	value = secret_value_new ("test1", -1, "text/plain");
	ret = secret_file_collection_replace (test->collection,
					      attributes, "label", value,
					      &error);
	g_assert_no_error (error);
	g_assert_true (ret);
	secret_value_unref (value);

	value = secret_value_new ("test2", -1, "text/plain");
	ret = secret_file_collection_replace (test->collection,
					      attributes, "label", value,
					      &error);
	g_assert_no_error (error);
	g_assert_true (ret);
	secret_value_unref (value);
	g_hash_table_unref (attributes);
}

static void
test_clear (Test *test,
	    gconstpointer unused)
{
	GHashTable *attributes;
	SecretValue *value;
	GError *error = NULL;
	gboolean ret;

	attributes = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
	g_hash_table_insert (attributes, g_strdup ("foo"), g_strdup ("a"));
	g_hash_table_insert (attributes, g_strdup ("bar"), g_strdup ("b"));
	g_hash_table_insert (attributes, g_strdup ("baz"), g_strdup ("c"));

	value = secret_value_new ("test1", -1, "text/plain");
	ret = secret_file_collection_replace (test->collection,
					      attributes, "label", value,
					      &error);
	g_assert_no_error (error);
	g_assert_true (ret);
	secret_value_unref (value);

	ret = secret_file_collection_clear (test->collection,
					    attributes,
					    &error);
	g_assert_no_error (error);
	g_assert_true (ret);
	g_hash_table_unref (attributes);
}

static void
test_search (Test *test,
	      gconstpointer unused)
{
	GHashTable *attributes;
	SecretValue *value;
	GError *error = NULL;
	GList *matches;
	gboolean ret;

	attributes = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
	g_hash_table_insert (attributes, g_strdup ("foo"), g_strdup ("a"));
	g_hash_table_insert (attributes, g_strdup ("bar"), g_strdup ("b"));
	g_hash_table_insert (attributes, g_strdup ("baz"), g_strdup ("c"));

	value = secret_value_new ("test1", -1, "text/plain");
	ret = secret_file_collection_replace (test->collection,
					      attributes, "label", value,
					      &error);
	g_assert_no_error (error);
	g_assert_true (ret);
	secret_value_unref (value);

	g_hash_table_remove (attributes, "foo");

	value = secret_value_new ("test2", -1, "text/plain");
	ret = secret_file_collection_replace (test->collection,
					      attributes, "label", value,
					      &error);
	g_assert_no_error (error);
	g_assert_true (ret);
	secret_value_unref (value);

	matches = secret_file_collection_search (test->collection, attributes);
	g_assert_cmpint (g_list_length (matches), ==, 2);
	g_list_free_full (matches, (GDestroyNotify)g_variant_unref);

	g_hash_table_unref (attributes);
}

static void
test_decrypt (Test *test,
	      gconstpointer unused)
{
	GHashTable *attributes;
	SecretValue *value;
	GError *error = NULL;
	GList *matches;
	SecretFileItem *item;
	const gchar *secret;
	gsize n_secret;
	gchar *label;
	gboolean ret;

	attributes = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
	g_hash_table_insert (attributes, g_strdup ("foo"), g_strdup ("a"));
	g_hash_table_insert (attributes, g_strdup ("bar"), g_strdup ("b"));
	g_hash_table_insert (attributes, g_strdup ("baz"), g_strdup ("c"));

	value = secret_value_new ("test1", -1, "text/plain");
	ret = secret_file_collection_replace (test->collection,
					      attributes, "label", value,
					      &error);
	g_assert_no_error (error);
	g_assert_true (ret);
	secret_value_unref (value);

	matches = secret_file_collection_search (test->collection, attributes);
	g_assert_cmpint (g_list_length (matches), ==, 1);

	item = _secret_file_item_decrypt ((GVariant *)matches->data,
					  test->collection,
					  &error);
	g_list_free_full (matches, (GDestroyNotify)g_variant_unref);
	g_assert_no_error (error);
	g_assert_nonnull (item);

	g_object_get (item, "label", &label, NULL);
	g_assert_cmpstr (label, ==, "label");
	g_free (label);

	value = secret_retrievable_retrieve_secret_sync (SECRET_RETRIEVABLE (item),
							 NULL,
							 &error);
	g_assert_no_error (error);

	secret = secret_value_get (value, &n_secret);
	g_assert_cmpstr (secret, ==, "test1");

	secret_value_unref (value);
	g_object_unref (item);
	g_hash_table_unref (attributes);
}

static void
on_write (GObject *source_object,
	  GAsyncResult *result,
	  gpointer user_data)
{
	SecretFileCollection *collection =
		SECRET_FILE_COLLECTION (source_object);
	Test *test = user_data;
	GError *error = NULL;
	gboolean ret;

	ret = secret_file_collection_write_finish (collection,
						   result,
						   &error);
	g_assert_no_error (error);
	g_assert_true (ret);

	g_main_loop_quit (test->loop);
}

static void
test_write (Test *test,
	    gconstpointer unused)
{
	GHashTable *attributes;
	SecretValue *value;
	GError *error = NULL;
	gboolean ret;

	attributes = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
	g_hash_table_insert (attributes, g_strdup ("foo"), g_strdup ("a"));
	g_hash_table_insert (attributes, g_strdup ("bar"), g_strdup ("b"));
	g_hash_table_insert (attributes, g_strdup ("baz"), g_strdup ("c"));

	value = secret_value_new ("test1", -1, "text/plain");
	ret = secret_file_collection_replace (test->collection,
					      attributes, "label1", value,
					      &error);
	g_assert_no_error (error);
	g_assert_true (ret);
	secret_value_unref (value);
	g_hash_table_unref (attributes);

	attributes = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
	g_hash_table_insert (attributes, g_strdup ("apple"), g_strdup ("a"));
	g_hash_table_insert (attributes, g_strdup ("orange"), g_strdup ("b"));
	g_hash_table_insert (attributes, g_strdup ("banana"), g_strdup ("c"));

	value = secret_value_new ("test1", -1, "text/plain");
	ret = secret_file_collection_replace (test->collection,
					      attributes, "label2", value,
					      &error);
	g_assert_no_error (error);
	g_assert_true (ret);
	secret_value_unref (value);
	g_hash_table_unref (attributes);

	secret_file_collection_write (test->collection,
				      NULL,
				      on_write,
				      test);

	g_main_loop_run (test->loop);
}

static void
test_read (Test *test,
	   gconstpointer unused)
{
	GHashTable *attributes;
	SecretValue *value;
	GError *error = NULL;
	GList *matches;
	SecretFileItem *item;
	const gchar *secret;
	gsize n_secret;
	gchar *label;

	attributes = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
	g_hash_table_insert (attributes, g_strdup ("foo"), g_strdup ("a"));

	matches = secret_file_collection_search (test->collection, attributes);
	g_assert_cmpint (g_list_length (matches), ==, 1);

	item = _secret_file_item_decrypt ((GVariant *)matches->data,
					  test->collection,
					  &error);
	g_list_free_full (matches, (GDestroyNotify)g_variant_unref);
	g_assert_no_error (error);
	g_assert_nonnull (item);

	g_object_get (item, "label", &label, NULL);
	g_assert_cmpstr (label, ==, "label1");
	g_free (label);

	value = secret_retrievable_retrieve_secret_sync (SECRET_RETRIEVABLE (item),
							 NULL,
							 &error);
	g_assert_no_error (error);

	secret = secret_value_get (value, &n_secret);
	g_assert_cmpstr (secret, ==, "test1");

	secret_value_unref (value);
	g_object_unref (item);
	g_hash_table_unref (attributes);
}

#define NUM_THREADS 10

typedef struct {
	gint index;
	gboolean success;
	GObject *backend;
} ThreadData;

typedef struct {
	gboolean done;
	gboolean result;
	GError *error;
} StoreResult;

typedef struct {
	gboolean done;
	SecretValue *value;
	GError *error;
} LookupResult;

static void
on_backend_new (GObject *source_object,
		GAsyncResult *result,
		gpointer user_data)
{
	GObject **out = user_data;
	GError *error = NULL;

	*out = g_async_initable_new_finish (G_ASYNC_INITABLE (source_object), result, &error);
	g_assert_no_error (error);
}

static void
on_store_done (GObject *source_object,
	       GAsyncResult *result,
	       gpointer user_data)
{
	StoreResult *sr = user_data;
	SecretBackendInterface *iface;

	iface = SECRET_BACKEND_GET_IFACE (source_object);
	sr->result = iface->store_finish (SECRET_BACKEND (source_object), result, &sr->error);
	sr->done = TRUE;
}

static void
on_lookup_done (GObject *source_object,
		GAsyncResult *result,
		gpointer user_data)
{
	LookupResult *lr = user_data;
	SecretBackendInterface *iface;

	iface = SECRET_BACKEND_GET_IFACE (source_object);
	lr->value = iface->lookup_finish (SECRET_BACKEND (source_object), result, &lr->error);
	lr->done = TRUE;
}


static gpointer
concurrent_store_thread (gpointer data)
{
	ThreadData *td = data;
	GMainContext *context;
	SecretBackendInterface *iface;
	GHashTable *attributes;
	SecretValue *value;
	StoreResult sr = { FALSE, FALSE, NULL };
	LookupResult lr = { FALSE, NULL, NULL };
	gchar *key_val;
	gchar *secret_val;
	const gchar *readback;

	context = g_main_context_new ();
	g_main_context_push_thread_default (context);

	key_val = g_strdup_printf ("item_%d", td->index);
	secret_val = g_strdup_printf ("secret_%d", td->index);

	attributes = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
	g_hash_table_insert (attributes, g_strdup ("item-id"), key_val);

	value = secret_value_new (secret_val, -1, "text/plain");

	iface = SECRET_BACKEND_GET_IFACE (td->backend);
	iface->store (SECRET_BACKEND (td->backend), NULL, attributes, NULL, "label", value, NULL, on_store_done, &sr);

	while (!sr.done) {
		g_main_context_iteration (context, TRUE);
	}

	g_assert_no_error (sr.error);
	g_assert_true (sr.result);

	/* Verify the stored value can be read back */
	iface->lookup (SECRET_BACKEND (td->backend), NULL, attributes, NULL, on_lookup_done, &lr);

	while (!lr.done) {
		g_main_context_iteration (context, TRUE);
	}

	g_assert_no_error (lr.error);
	g_assert_nonnull (lr.value);
	readback = secret_value_get_text (lr.value);
	g_assert_cmpstr (readback, ==, secret_val);

	g_main_context_pop_thread_default (context);
	g_main_context_unref (context);

	td->success = sr.result;

	secret_value_unref (lr.value);
	secret_value_unref (value);
	g_hash_table_unref (attributes);
	g_free (secret_val);

	return NULL;
}

static void
setup_concurrent (Test *test,
		  gconstpointer data)
{
	gchar *path;

	test->directory = egg_tests_create_scratch_directory (NULL, NULL);
	test->loop = g_main_loop_new (NULL, TRUE);

	path = g_build_filename (test->directory, "default.keyring", NULL);
	g_setenv ("SECRET_FILE_TEST_PATH", path, TRUE);
	g_setenv ("SECRET_FILE_TEST_PASSWORD", "password", TRUE);
	g_free (path);
}

static void
teardown_concurrent (Test *test,
		     gconstpointer unused)
{
	g_unsetenv ("SECRET_FILE_TEST_PATH");
	g_unsetenv ("SECRET_FILE_TEST_PASSWORD");

	egg_tests_remove_scratch_directory (test->directory);
	g_free (test->directory);
	g_main_loop_unref (test->loop);
}

static void
test_concurrent_write (void)
{
	g_test_trap_subprocess ("/file-collection/concurrent-write/subprocess", 0,
				G_TEST_SUBPROCESS_INHERIT_STDOUT | G_TEST_SUBPROCESS_INHERIT_STDERR);
	g_test_trap_assert_passed ();
}

static void
test_concurrent_write_subprocess (Test *test,
				  gconstpointer unused)
{
	GThread *threads[NUM_THREADS];
	ThreadData thread_data[NUM_THREADS];
	GObject *backend = NULL;
	SecretBackendInterface *iface;
	GMainContext *context;
	gchar *path;
	gint i;

	path = g_build_filename (test->directory, "default.keyring", NULL);

	context = g_main_context_new ();
	g_main_context_push_thread_default (context);

	g_async_initable_new_async (SECRET_TYPE_FILE_BACKEND,
				    G_PRIORITY_DEFAULT,
				    NULL,
				    on_backend_new,
				    &backend,
				    "flags", SECRET_BACKEND_NONE,
				    NULL);

	while (backend == NULL) {
		g_main_context_iteration (context, TRUE);
	}

	g_main_context_pop_thread_default (context);
	g_main_context_unref (context);

	for (i = 0; i < NUM_THREADS; i++) {
		thread_data[i].index = i;
		thread_data[i].success = FALSE;
		thread_data[i].backend = backend;
	}

	for (i = 0; i < NUM_THREADS; i++) {
		threads[i] = g_thread_new (NULL, concurrent_store_thread, &thread_data[i]);
	}

	for (i = 0; i < NUM_THREADS; i++) {
		g_thread_join (threads[i]);
	}

	g_object_unref (backend);

	/* Re-create a fresh backend and verify all items are present */
	backend = NULL;
	context = g_main_context_new ();
	g_main_context_push_thread_default (context);

	g_async_initable_new_async (SECRET_TYPE_FILE_BACKEND,
				    G_PRIORITY_DEFAULT,
				    NULL,
				    on_backend_new,
				    &backend,
				    "flags", SECRET_BACKEND_NONE,
				    NULL);

	while (backend == NULL) {
		g_main_context_iteration (context, TRUE);
	}

	iface = SECRET_BACKEND_GET_IFACE (backend);

	for (i = 0; i < NUM_THREADS; i++) {
		GHashTable *attributes;
		LookupResult lr = { FALSE, NULL, NULL };
		gchar *key_val;
		gchar *secret_val;
		const gchar *readback;

		key_val = g_strdup_printf ("item_%d", i);
		secret_val = g_strdup_printf ("secret_%d", i);
		attributes = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
		g_hash_table_insert (attributes, g_strdup ("item-id"), key_val);

		iface->lookup (SECRET_BACKEND (backend), NULL, attributes, NULL, on_lookup_done, &lr);

		while (!lr.done) {
			g_main_context_iteration (context, TRUE);
		}

		g_assert_no_error (lr.error);
		g_assert_nonnull (lr.value);
		readback = secret_value_get_text (lr.value);
		g_assert_cmpstr (readback, ==, secret_val);

		secret_value_unref (lr.value);
		g_hash_table_unref (attributes);
		g_free (secret_val);
	}

	g_main_context_pop_thread_default (context);
	g_main_context_unref (context);

	g_object_unref (backend);
	g_free (path);
}

#define NUM_ITEMS 20

static void
test_same_thread_async_queue (Test *test,
			      gconstpointer unused)
{
	GObject *backend = NULL;
	SecretBackendInterface *iface;
	GMainContext *context;
	StoreResult srs[NUM_ITEMS];
	gint i;
	gboolean all_done;

	context = g_main_context_new ();
	g_main_context_push_thread_default (context);

	g_async_initable_new_async (SECRET_TYPE_FILE_BACKEND,
				    G_PRIORITY_DEFAULT,
				    NULL,
				    on_backend_new,
				    &backend,
				    "flags", SECRET_BACKEND_NONE,
				    NULL);

	while (backend == NULL) {
		g_main_context_iteration (context, TRUE);
	}

	iface = SECRET_BACKEND_GET_IFACE (backend);

	for (i = 0; i < NUM_ITEMS; i++) {
		srs[i].done = FALSE;
		srs[i].result = FALSE;
		srs[i].error = NULL;
	}

	/* Dispatch all store operations sequentially without waiting in between */
	for (i = 0; i < NUM_ITEMS; i++) {
		GHashTable *attributes;
		SecretValue *value;
		gchar *key_val = g_strdup_printf ("item_%d", i);
		gchar *secret_val = g_strdup_printf ("secret_%d", i);

		attributes = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
		g_hash_table_insert (attributes, g_strdup ("item-id"), key_val);
		value = secret_value_new (secret_val, -1, "text/plain");

		iface->store (SECRET_BACKEND (backend), NULL, attributes, NULL, "label", value, NULL, on_store_done, &srs[i]);

		secret_value_unref (value);
		g_hash_table_unref (attributes);
		g_free (secret_val);
	}

	/* Run loop until all stores complete */
	do {
		all_done = TRUE;
		for (i = 0; i < NUM_ITEMS; i++) {
			if (!srs[i].done) {
				all_done = FALSE;
				break;
			}
		}
		if (!all_done)
			g_main_context_iteration (context, TRUE);
	} while (!all_done);

	for (i = 0; i < NUM_ITEMS; i++) {
		g_assert_no_error (srs[i].error);
		g_assert_true (srs[i].result);
	}

	/* Verify all items can be read back */
	for (i = 0; i < NUM_ITEMS; i++) {
		GHashTable *attributes;
		LookupResult lr = { FALSE, NULL, NULL };
		gchar *key_val = g_strdup_printf ("item_%d", i);
		gchar *secret_val = g_strdup_printf ("secret_%d", i);
		const gchar *readback;

		attributes = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
		g_hash_table_insert (attributes, g_strdup ("item-id"), key_val);

		iface->lookup (SECRET_BACKEND (backend), NULL, attributes, NULL, on_lookup_done, &lr);

		while (!lr.done) {
			g_main_context_iteration (context, TRUE);
		}

		g_assert_no_error (lr.error);
		g_assert_nonnull (lr.value);
		readback = secret_value_get_text (lr.value);
		g_assert_cmpstr (readback, ==, secret_val);

		secret_value_unref (lr.value);
		g_hash_table_unref (attributes);
		g_free (secret_val);
	}

	g_main_context_pop_thread_default (context);
	g_main_context_unref (context);

	g_object_unref (backend);
}

int
main (int argc, char **argv)
{
	g_test_init (&argc, &argv, NULL);
	g_set_prgname ("test-file-collection");
	g_test_add ("/file-collection/init", Test, NULL, setup, test_init, teardown);
	g_test_add ("/file-collection/replace", Test, NULL, setup, test_replace, teardown);
	g_test_add ("/file-collection/clear", Test, NULL, setup, test_clear, teardown);
	g_test_add ("/file-collection/search", Test, NULL, setup, test_search, teardown);
	g_test_add ("/file-collection/decrypt", Test, NULL, setup, test_decrypt, teardown);
	g_test_add ("/file-collection/write", Test, NULL, setup, test_write, teardown);
	g_test_add ("/file-collection/read", Test, "default.keyring", setup, test_read, teardown);
	g_test_add_func ("/file-collection/concurrent-write", test_concurrent_write);
	g_test_add ("/file-collection/concurrent-write/subprocess", Test, NULL, setup_concurrent, test_concurrent_write_subprocess, teardown_concurrent);
	g_test_add ("/file-collection/same-thread-async-queue", Test, NULL, setup_concurrent, test_same_thread_async_queue, teardown_concurrent);

	return egg_tests_run_with_loop ();
}
