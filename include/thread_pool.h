/**
 * thread_pool.h - Fixed-size worker pool with work-stealing queue
 *
 * A simple task queue serviced by a fixed number of worker threads.
 * Workers block on a condition variable when idle and wake up when
 * work is submitted.
 */
#ifndef THREAD_POOL_H
#define THREAD_POOL_H

#include "common.h"
#include <pthread.h>

/* Work function signature */
typedef void (*work_func_t)(void *arg);

/* A single work item in the queue */
typedef struct work_item {
    work_func_t        func;
    void              *arg;
    struct work_item  *next;
} work_item_t;

/* Thread pool structure */
typedef struct {
    pthread_t         *threads;         /* worker thread array */
    int                num_threads;     /* number of worker threads */
    atomic_bool        shutdown;        /* set to true to stop workers */

    work_item_t       *queue_head;      /* MPSC linked-list queue head */
    work_item_t       *queue_tail;      /* queue tail */
    int                queue_depth;     /* current number of pending items */
    pthread_mutex_t    queue_lock;      /* protects the queue */
    pthread_cond_t     queue_cond;      /* signaled when work is enqueued */

    /* Metrics */
    atomic_uint_fast64_t jobs_processed;
    atomic_uint_fast64_t jobs_dropped;
} thread_pool_t;

/**
 * Create a thread pool with `num_threads` workers.
 * If num_threads is 0, uses (2 * number of CPU cores).
 * Returns NULL on failure.
 */
thread_pool_t *thread_pool_create(int num_threads);

/**
 * Destroy the thread pool. Waits for all workers to finish their
 * current task and exit.
 */
void thread_pool_destroy(thread_pool_t *pool);

/**
 * Submit a work item to the pool. The function will be called from
 * a worker thread. Non-blocking: returns immediately.
 * Returns 0 on success, -1 if the queue is full or pool is shutting down.
 */
int thread_pool_submit(thread_pool_t *pool, work_func_t func, void *arg);

/**
 * Get current pool statistics.
 */
void thread_pool_get_stats(thread_pool_t *pool, uint64_t *processed,
                           uint64_t *dropped, int *queue_depth);

#endif /* THREAD_POOL_H */
