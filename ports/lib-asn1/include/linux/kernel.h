#ifndef LINUX_KERNEL_H
#define LINUX_KERNEL_H
#define pr_debug(...) do{}while(0)
#define pr_err(...) do{}while(0)
#define unlikely(x) (x)
#define EXPORT_SYMBOL_GPL(x)
#define EXPORT_SYMBOL(x)
#define MODULE_DESCRIPTION(x)
#define MODULE_LICENSE(x)
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define fallthrough do{}while(0)  /* fallthrough marker; C falls through naturally */
#endif
