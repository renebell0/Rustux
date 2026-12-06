#!/bin/sh
set -e
LINUX_REF=${LINUX_REF:-$HOME/linux-ref}
fails=0
check() {
    file=$1; needle=$2; label=$3
    if ! grep -qF -- "$needle" "$LINUX_REF/$file" 2>/dev/null; then
        echo "DRIFT: $label ($file): needle not found"
        fails=$((fails + 1))
    fi
}
check lib/dynamic_queue_limits.c '#define POSDIFF(A, B) ((int)((A) - (B)) > 0 ? (A) - (B) : 0)' 'POSDIFF signed-diff idiom'
check lib/dynamic_queue_limits.c '#define AFTER_EQ(A, B) ((int)((A) - (B)) >= 0)' 'AFTER_EQ signed-diff idiom'
check lib/dynamic_queue_limits.c 'ovlimit = POSDIFF(num_queued - dql->num_completed, limit);' 'over-limit computation'
check lib/dynamic_queue_limits.c 'inprogress = num_queued - completed;' 'in-progress computation'
check lib/dynamic_queue_limits.c 'all_prev_completed = AFTER_EQ(completed, dql->prev_num_queued);' 'all-prev-completed'
check lib/dynamic_queue_limits.c 'limit += POSDIFF(completed, dql->prev_num_queued) +' 'starvation: limit growth'
check lib/dynamic_queue_limits.c 'slack = POSDIFF(limit + dql->prev_ovlimit,' 'slack upper bound'
check lib/dynamic_queue_limits.c 'slack_last_objs = dql->prev_ovlimit ?' 'slack_last_objs guard'
check lib/dynamic_queue_limits.c 'slack = max(slack, slack_last_objs);' 'slack max'
check lib/dynamic_queue_limits.c 'if (slack < dql->lowest_slack)' 'lowest slack tracking'
check lib/dynamic_queue_limits.c 'limit = POSDIFF(limit, dql->lowest_slack);' 'slack applied after hold'
check lib/dynamic_queue_limits.c 'limit = clamp(limit, dql->min_limit, dql->max_limit);' 'limit bounds'
check lib/dynamic_queue_limits.c 'if (limit != dql->limit) {' 'ovlimit zeroed on limit change'
check lib/dynamic_queue_limits.c 'dql->adj_limit = limit + completed;' 'adj_limit update'
check lib/dynamic_queue_limits.c 'dql->stall_max = max_t(unsigned short, dql->stall_max, now - t);' 'stall max tracking'
check lib/dynamic_queue_limits.c 'dql->last_reap = now;' 'reap time update'
check lib/dynamic_queue_limits.c 'dql->history_head = jiffies / BITS_PER_LONG;' 'reset history head'
check include/linux/dynamic_queue_limits.h '#define DQL_MAX_OBJECT (UINT_MAX / 16)' 'max object bound'
check include/linux/dynamic_queue_limits.h '#define DQL_MAX_LIMIT ((UINT_MAX / 2) - DQL_MAX_OBJECT)' 'max limit bound'
check include/linux/dynamic_queue_limits.h 'if (WARN_ON_ONCE(count > DQL_MAX_OBJECT))' 'queued WARN guard'
check include/linux/dynamic_queue_limits.h 'dql->num_queued += count;' 'queued accumulation'
check include/linux/dynamic_queue_limits.h 'return READ_ONCE(dql->adj_limit) - READ_ONCE(dql->num_queued);' 'avail subtraction'
check include/linux/dynamic_queue_limits.h 'WRITE_ONCE(DQL_HIST_ENT(dql, now_hi), map | BIT_MASK(now));' 'stall history bit set'
check include/linux/dynamic_queue_limits.h 'DQL_HIST_ENT(dql, dql->history_head + i + 1) = 0;' 'history ring clear'
if [ "$fails" -gt 0 ]; then
    echo "check-sources: $fails DRIFT(S)"
    exit 1
fi
echo "check-sources: upstream anchors intact"
