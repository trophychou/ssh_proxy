/**
 * thread_pool.c - Fixed-size worker thread pool implementation
 */
#include "thread_pool.h"
#include "logger.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Default: auto-size to 2x CPU cores, minimum 2 */
static int thread_pool_auto_size(void)
{
#ifdef PLATFORM_WINDOWS
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    int n = (int)si.dwNumberOfProcessors;
    if (n < 1) n = 2;
    return n * 2;
#else
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n < 1) n = 2;
    return (int)(n * 2);
#endif
}

/* ================================================================
 * Worker thread entry point
 * ================================================================ */

static void *worker_thread(void *arg)
{
    thread_pool_t *pool = (thread_pool_t *)arg;
    work_item_t   *item;

    log_debug("worker thread started (tid=%lu)", (unsigned long)pthread_self());

    for (;;) {
        /* Lock and wait for work */
        pthread_mutex_lock(&pool->queue_lock);

        while (pool->queue_head == NULL && !atomic_load(&pool->shutdown)) {
            pthread_cond_wait(&pool->queue_cond, &pool->queue_lock);
        }

        /* Check shutdown */
        if (atomic_load(&pool->shutdown)) {
            pthread_mutex_unlock(&pool->queue_lock);
            break;
        }

        /* Dequeue work item */
        item = pool->queue_head;
        if (item) {
            pool->queue_head = item->next;
            if (pool->queue_head == NULL)
                pool->queue_tail = NULL;
            pool->queue_depth--;
        }

        pthread_mutex_unlock(&pool->queue_lock);

        /* Execute the work */
        if (item) {
            item->func(item->arg);
            atomic_fetch_add(&pool->jobs_processed, 1);
            free(item);
        }
    }

    log_debug("worker thread exiting (tid=%lu)", (unsigned long)pthread_self());
    return NULL;
}

/* ================================================================
 * Public API
 * ================================================================ */

thread_pool_t *thread_pool_create(int num_threads)
{
    thread_pool_t *pool;
    int i;

    if (num_threads <= 0)
        num_threads = thread_pool_auto_size();

    pool = calloc(1, sizeof(*pool));
    if (!pool)
        return NULL;

    pool->num_threads = num_threads;
    pool->shutdown = false;
    pool->queue_head = NULL;
    pool->queue_tail = NULL;
    pool->queue_depth = 0;

    if (pthread_mutex_init(&pool->queue_lock, NULL) != 0) {
        free(pool);
        return NULL;
    }

    if (pthread_cond_init(&pool->queue_cond, NULL) != 0) {
        pthread_mutex_destroy(&pool->queue_lock);
        free(pool);
        return NULL;
    }

    pool->threads = calloc((size_t)num_threads, sizeof(pthread_t));
    if (!pool->threads) {
        pthread_cond_destroy(&pool->queue_cond);
        pthread_mutex_destroy(&pool->queue_lock);
        free(pool);
        return NULL;
    }

    for (i = 0; i < num_threads; i++) {
        if (pthread_create(&pool->threads[i], NULL, worker_thread, pool) != 0) {
            log_error("failed to create worker thread %d", i);
            /* Signal remaining threads to stop */
            atomic_store(&pool->shutdown, true);
            pthread_cond_broadcast(&pool->queue_cond);
            /* Join already created threads */
            for (int j = 0; j < i; j++) {
                pthread_join(pool->threads[j], NULL);
            }
            pthread_cond_destroy(&pool->queue_cond);
            pthread_mutex_destroy(&pool->queue_lock);
            free(pool->threads);
            free(pool);
            return NULL;
        }
    }

    log_info("thread pool created with %d workers", num_threads);
    return pool;
}

void thread_pool_destroy(thread_pool_t *pool)
{
    int i;

    if (!pool)
        return;

    log_info("shutting down thread pool (%llu jobs processed, %llu dropped)",
             (unsigned long long)atomic_load(&pool->jobs_processed),
             (unsigned long long)atomic_load(&pool->jobs_dropped));

    /* Signal shutdown */
    atomic_store(&pool->shutdown, true);
    pthread_cond_broadcast(&pool->queue_cond);

    /* Wait for all workers */
    for (i = 0; i < pool->num_threads; i++) {
        pthread_join(pool->threads[i], NULL);
    }

    /* Clean up remaining queue items */
    while (pool->queue_head) {
        work_item_t *item = pool->queue_head;
        pool->queue_head = item->next;
        free(item);
    }

    pthread_cond_destroy(&pool->queue_cond);
    pthread_mutex_destroy(&pool->queue_lock);
    free(pool->threads);
    free(pool);

    log_info("thread pool destroyed");
}

int thread_pool_submit(thread_pool_t *pool, work_func_t func, void *arg)
{
    work_item_t *item;

    if (!pool || !func)
        return -1;

    if (atomic_load(&pool->shutdown))
        return -1;

    item = malloc(sizeof(*item));
    if (!item) {
        atomic_fetch_add(&pool->jobs_dropped, 1);
        return -1;
    }

    item->func = func;
    item->arg  = arg;
    item->next = NULL;

    pthread_mutex_lock(&pool->queue_lock);

    /* Enqueue */
    if (pool->queue_tail) {
        pool->queue_tail->next = item;
        pool->queue_tail = item;
    } else {
        pool->queue_head = item;
        pool->queue_tail = item;
    }
    pool->queue_depth++;

    pthread_mutex_unlock(&pool->queue_lock);

    /* Wake one worker */
    pthread_cond_signal(&pool->queue_cond);

    return 0;
}

void thread_pool_get_stats(thread_pool_t *pool, uint64_t *processed,
                           uint64_t *dropped, int *queue_depth)
{
    if (!pool)
        return;

    if (processed)
        *processed = atomic_load(&pool->jobs_processed);
    if (dropped)
        *dropped = atomic_load(&pool->jobs_dropped);
    if (queue_depth) {
        pthread_mutex_lock(&pool->queue_lock);
        *queue_depth = pool->queue_depth;
        pthread_mutex_unlock(&pool->queue_lock);
    }
}
