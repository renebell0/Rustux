/* Reference for the orphan-reaper choice, transcribed from
 * linux-ref v7.4-rc3 kernel/exit.c find_new_reaper:
 *   1. a live member of the dying task's own thread group
 *      (find_alive_thread),
 *   2. the first armed child-subreaper ancestor in the same
 *      pid namespace,
 *   3. the namespace child_reaper (init).
 * Rustux divergence (declared in klib/src/reaper.rs): the root
 * namespace's child_reaper arm fires only when pid 1 armed
 * PR_SET_CHILD_SUBREAPER — in the suite image pid 1 is a test
 * ELF, not an init. Non-root namespace orphans never fall
 * through to the root init.
 * Enumerates every input combination and prints the choice. */
#include <stdio.h>

static unsigned long choose(unsigned long group, unsigned long sub,
                            unsigned long ns_init, int in_ns,
                            unsigned long global_init, int armed)
{
    if (group)
        return group;
    if (in_ns) {
        if (ns_init)
            return ns_init;
        return sub;
    }
    if (sub)
        return sub;
    if (armed)
        return global_init;
    return 0;
}

int main(void)
{
    static const unsigned long groups[] = {0, 42};
    static const unsigned long subs[] = {0, 7};
    static const unsigned long ns_inits[] = {0, 99};
    static const unsigned long globals[] = {0, 1};
    int n = 0;
    for (int gi = 0; gi < 2; gi++)
    for (int si = 0; si < 2; si++)
    for (int ni = 0; ni < 2; ni++)
    for (int in_ns = 0; in_ns < 2; in_ns++)
    for (int gl = 0; gl < 2; gl++)
    for (int armed = 0; armed < 2; armed++) {
        unsigned long r = choose(groups[gi], subs[si], ns_inits[ni],
                                 in_ns, globals[gl], armed);
        printf("group=%lu sub=%lu ns_init=%lu in_ns=%d global=%lu "
               "armed=%d -> %lu\n",
               groups[gi], subs[si], ns_inits[ni], in_ns,
               globals[gl], armed, r);
        n++;
    }
    printf("cases=%d\n", n);
    return 0;
}
