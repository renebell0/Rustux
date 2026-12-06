/* Distilled verbatim extraction: lib/list_sort.c bottom-up mergesort.
 * Index-based nodes (LNIL = NULL); next/prev indices. Stability rule
 * (equal takes 'a') preserved exactly; merge/merge_final/pending-bit
 * machinery verbatim shape. */
#ifndef LISTSORT_CORE_C
#define LISTSORT_CORE_C
#include <stdint.h>
#include <stddef.h>

#define LNIL (-1)
#define LMAXN 64

typedef struct {
    int next, prev;
    uint32_t key;
    int inuse;
} lsnode_t;

typedef struct {
    lsnode_t n[LMAXN];
    int head; /* sentinel head node index — uses slot LMAXN-1 reserved? no:
               * head is implicit; harness supplies the list head separately */
} lstree_t;

/* harness-owned: nodes array + head sentinel modeled as index LSENT */
static lsnode_t LN[LMAXN];
#define LSENT (LMAXN - 1) /* sentinel slot reserved for the head */

static void ls_reset(void) {
    for (int i = 0; i < LMAXN; i++) {
        LN[i].next = LN[i].prev = LNIL;
        LN[i].key = 0;
        LN[i].inuse = 0;
    }
    LN[LSENT].next = LN[LSENT].prev = LSENT;
    LN[LSENT].inuse = 1;
}

typedef int (*ls_cmp_t)(uint32_t ka, uint32_t kb);

/* verbatim shape: merge — null-terminated singly-linked, prev unmaintained.
 * In index form: *tail writes become direct next-assignments tracked by
 * "which node's next field / or the head output". We model struct-head**
 * with an explicit (owner,slot) encoding: owner -1 = write to local head
 * out param; else owner = node index whose .next is written. */
static int ls_merge(ls_cmp_t cmp, int a, int b) {
    int head = LNIL;
    /* tail_target: -2 = write into `head` local; else node index */
    int tail_owner = -2;

    for (;;) {
        if (cmp(LN[a].key, LN[b].key) <= 0) {
            /* *tail = a */
            if (tail_owner == -2) head = a; else LN[tail_owner].next = a;
            tail_owner = a;
            a = LN[a].next;
            if (a == LNIL) {
                if (tail_owner == -2) head = b; else LN[tail_owner].next = b;
                break;
            }
        } else {
            if (tail_owner == -2) head = b; else LN[tail_owner].next = b;
            tail_owner = b;
            b = LN[b].next;
            if (b == LNIL) {
                if (tail_owner == -2) head = a; else LN[tail_owner].next = a;
                break;
            }
        }
    }
    return head;
}

/* verbatim shape: merge_final — rebuilds prev links into sentinel head */
static void ls_merge_final(ls_cmp_t cmp, int a, int b) {
    int tail = LSENT;
    for (;;) {
        if (cmp(LN[a].key, LN[b].key) <= 0) {
            LN[tail].next = a;
            LN[a].prev = tail;
            tail = a;
            a = LN[a].next;
            if (a == LNIL)
                break;
        } else {
            LN[tail].next = b;
            LN[b].prev = tail;
            tail = b;
            b = LN[b].next;
            if (b == LNIL) {
                b = a;
                break;
            }
        }
    }
    /* finish linking remainder of b onto tail */
    LN[tail].next = b;
    int bb = b;
    while (bb != LNIL) {
        LN[bb].prev = tail;
        tail = bb;
        bb = LN[bb].next;
    }
    LN[tail].next = LSENT;
    LN[LSENT].prev = tail;
}

/* verbatim shape: list_sort main */
static void list_sort_core(ls_cmp_t cmp) {
    int list = LN[LSENT].next, pending = LNIL;
    size_t count = 0;

    if (list == LN[LSENT].prev) /* zero or one elements */
        return;

    /* convert to null-terminated singly-linked */
    LN[LN[LSENT].prev].next = LNIL;

    do {
        size_t bits;
        int tail_owner = -2; /* -2 = &pending local; else node whose .prev chain we walk */
        /* find the least-significant clear bit in count —
         * tail walks the prev chain: tail = &(*tail)->prev */
        int tail_node = LNIL; /* mirrors (*tail) dereference chain */
        (void)tail_node;
        /* upstream: struct list_head **tail = &pending; walking prev-links.
         * In index form we track the owner of the slot that will receive
         * the merge result: either `pending` local (owner -2) or node X
         * whose PREV field holds the sublist pointer (owner X). */
        int walk = pending;
        int owner = -2;
        for (bits = count; bits & 1; bits >>= 1) {
            owner = walk;
            walk = LN[walk].prev;
        }
        (void)tail_owner;

        /* do the indicated merge */
        if (bits) {
            int a2, b2;
            if (owner == -2) {
                a2 = pending;
            } else {
                a2 = LN[owner].prev;
            }
            b2 = LN[a2].prev;
            int m = ls_merge(cmp, b2, a2);
            /* install merged result in place of inputs */
            LN[m].prev = LN[b2].prev;
            if (owner == -2) {
                pending = m;
            } else {
                LN[owner].prev = m;
            }
        }

        /* move one element from input list to pending */
        LN[list].prev = pending;
        pending = list;
        list = LN[list].next;
        LN[pending].next = LNIL;
        count++;
    } while (list != LNIL);

    /* end of input: merge all pending lists */
    list = pending;
    pending = LN[pending].prev;
    for (;;) {
        int next = LN[pending].prev;
        if (next == LNIL)
            break;
        list = ls_merge(cmp, pending, list);
        pending = next;
    }
    ls_merge_final(cmp, pending, list);
}
#endif
