#include <stdio.h>
#include <limits.h>
#include "lockutils_core.c"
static int fails;
#define CK(c) do{ if(!(c)){fails++;printf("FAIL %d: %s\n",__LINE__,#c);} }while(0)
int main(void){
    atomic_t a; spinlock_t l; unsigned long f;

    /* dec_and_lock: count>1 -> decrement, no lock */
    a=3; l=0; CK(atomic_dec_and_lock(&a,&l)==0); CK(a==2); CK(l==0);
    /* count==2 -> 1, still no lock */
    CK(atomic_dec_and_lock(&a,&l)==0); CK(a==1); CK(l==0);
    /* count==1 -> locked, return 1, count==0 */
    CK(atomic_dec_and_lock(&a,&l)==1); CK(a==0); CK(l==1); l=0;
    /* count==0 -> -1, no lock */
    CK(atomic_dec_and_lock(&a,&l)==0); CK(a==-1); CK(l==0);
    /* count==-2 -> -3 */
    a=-2; CK(atomic_dec_and_lock(&a,&l)==0); CK(a==-3);
    /* INT_MIN wraps */
    a=INT32_MIN; CK(atomic_dec_and_lock(&a,&l)==0); CK(a==INT32_MAX);

    /* irqsave variant: same semantics + flags stored */
    a=2; f=0xFFFF; CK(_atomic_dec_and_lock_irqsave(&a,&l,&f)==0); CK(a==1); CK(f==0xFFFF); /* fast path: flags untouched */
    CK(_atomic_dec_and_lock_irqsave(&a,&l,&f)==1); CK(a==0); CK(l==1); l=0;

    /* raw variants identical */
    a=1; CK(atomic_dec_and_raw_lock(&a,&l)==1); CK(a==0); CK(l==1); l=0;
    a=1; CK(_atomic_dec_and_raw_lock_irqsave(&a,&l,&f)==1); CK(a==0); CK(l==1);

    /* bucket_locks sizing */
    static spinlock_t ar[1024];
    locks_arr=ar; locks_cap=1024; { static uint32_t rr=0x1235; XR=&rr; } alloc_fail_pct=0;
    spinlock_t *locks; unsigned int mask;
    set_nr_pcpus(8);
    CK(__alloc_bucket_spinlocks(&locks,&mask,64,0)==0); CK(mask==63); /* mult=0 -> size=max */
    CK(__alloc_bucket_spinlocks(&locks,&mask,64,1)==0); CK(mask==7);  /* 8*1<64 -> 8 */
    CK(__alloc_bucket_spinlocks(&locks,&mask,64,4)==0); CK(mask==31); /* 8*4=32<64 */
    CK(__alloc_bucket_spinlocks(&locks,&mask,16,8)==0); CK(mask==15); /* 8*8=64>16 -> 16 */
    set_nr_pcpus(128);
    CK(__alloc_bucket_spinlocks(&locks,&mask,256,4)==0); CK(mask==255); /* nr clamped to 64: 64*4=256 */
    set_nr_pcpus(1);
    CK(__alloc_bucket_spinlocks(&locks,&mask,32,2)==0); CK(mask==1);
    /* locks init'd */
    CK(locks[0]==0 && locks[1]==0);
    /* alloc failure: mask untouched */
    alloc_fail_pct=100;
    locks=NULL; mask=0xAA;
    CK(__alloc_bucket_spinlocks(&locks,&mask,64,0)==-ENOMEM); CK(mask==0xAA); CK(locks==NULL);

    printf(fails?"selftest: %d FAILS\n":"selftest: PASS\n",fails);
    return fails;
}
