#include <stdint.h>
/* Reference model transcribed from linux-ref v7.4-rc3:
 * virtgpu_gem.c virtio_gpu_mode_dumb_create (bpp==32, pitch=w*4,
 * size=ALIGN(pitch*h, PAGE_SIZE)), virtgpu_plane.c
 * virtio_gpu_translate_format, uapi/linux/virtio_gpu.h command
 * layouts. Ceilings/errno choices mirror klib::drm_gem. */
#include <stdint.h>
#include <string.h>
#define EINVAL_ (-22)
#define ENOMEM_ (-12)
static int dumb_layout(uint32_t w,uint32_t h,uint32_t bpp,uint32_t flags,
                       uint32_t *pitch,uint64_t *size){
    if(bpp!=32||flags!=0||w==0||h==0) return EINVAL_;
    uint64_t p=(uint64_t)w*4; if(p>0xffffffffULL) return ENOMEM_;
    uint64_t raw=p*h; uint64_t sz=(raw+4095)&~4095ULL;
    if(sz>64ULL*1024*1024) return ENOMEM_;
    *pitch=(uint32_t)p; *size=sz; return 0;
}
static int fmt_map(uint32_t f){
    switch(f){
    case 0x34325258u: return 2;   /* XRGB8888 -> B8G8R8X8 */
    case 0x34325241u: return 1;   /* ARGB8888 -> B8G8R8A8 */
    case 0x34324258u: return 134; /* XBGR8888 -> R8G8B8X8 */
    case 0x34324241u: return 68;  /* ABGR8888 -> X8B8G8R8 */
    default: return -1;
    }
}
static void put32(uint8_t*b,int o,uint32_t v){memcpy(b+o,&v,4);}
static void put64(uint8_t*b,int o,uint64_t v){memcpy(b+o,&v,8);}
static int vgpu_encode(uint32_t cmd,uint32_t a,uint32_t b_,uint32_t c,uint32_t d,uint8_t*buf,int cap){
    int len;
    switch(cmd){
    case 0x0100: len=24; break;
    case 0x0101: len=40; break;
    case 0x0102: case 0x0107: case 0x0106: len=32; break;
    case 0x0103: case 0x0104: len=48; break;
    case 0x0105: len=56; break;
    default: return -1;
    }
    if(cap<len) return -1;
    memset(buf,0,len); put32(buf,0,cmd);
    switch(cmd){
    case 0x0100: break;
    case 0x0101: put32(buf,24,a);put32(buf,28,b_);put32(buf,32,c);put32(buf,36,d);break;
    case 0x0102: case 0x0107: put32(buf,24,a);break;
    case 0x0103: put32(buf,32,c);put32(buf,36,d);put32(buf,40,a);put32(buf,44,b_);break;
    case 0x0104: put32(buf,32,b_);put32(buf,36,c);put32(buf,40,a);break;
    case 0x0105: put32(buf,32,b_);put32(buf,36,c);put64(buf,40,d);put32(buf,48,a);break;
    case 0x0106: put32(buf,24,a);put32(buf,28,b_);break;
    }
    return len;
}

static uint64_t xs, fnv;
static uint64_t xnext(void){xs^=xs<<13;xs^=xs>>7;xs^=xs<<17;return xs;}
static void fold(uint64_t v){for(int i=0;i<8;i++){fnv^=(v>>(i*8))&0xff;fnv*=1099511628211ULL;}}
uint64_t wrap_vgpu_seq(int64_t seed,int64_t nops_i,int64_t seed2){
    xs=(uint64_t)seed*2654435761ULL+(uint64_t)seed2+1; fnv=1469598103934665603ULL;
    int nops=(int)(nops_i&0x3ff); if(nops<1)nops=1;
    static const uint32_t fmts[]={0x34325258u,0x34325241u,0x34324258u,0x34324241u,0,0xdeadbeefu};
    static const uint32_t cmds[]={0x0100,0x0101,0x0102,0x0103,0x0104,0x0105,0x0106,0x0107,0x9999};
    for(int i=0;i<nops;i++){
        uint64_t r=xnext();
        uint32_t w=(uint32_t)(r%9000), h=(uint32_t)((r>>16)%9000);
        uint32_t bpp=(r>>32)%40, flags=(uint32_t)((r>>40)&3);
        uint32_t pitch=0; uint64_t size=0;
        int e=dumb_layout(w,h,bpp,flags,&pitch,&size);
        fold((uint64_t)(int64_t)e); fold(pitch); fold(size);
        fold((uint64_t)(int64_t)fmt_map(fmts[r%6]));
        uint8_t buf[64]; memset(buf,0xaa,sizeof buf);
        int n=vgpu_encode(cmds[(r>>8)%9],(uint32_t)r,(uint32_t)(r>>16),
                          (uint32_t)(r>>32),(uint32_t)(r>>48),buf,64);
        fold((uint64_t)(int64_t)n);
        if(n>0) for(int j=0;j<n;j++) fold(buf[j]);
    }
    return fnv;
}

/* ---- DRM master/auth + per-file handles (run-661) ----
 * Transcribed from linux-ref v7.4-rc3 drm_auth.c (master groups,
 * getmagic/authmagic, set/drop master perm + errno order),
 * drm_ioctl.c drm_ioctl_permit, drm_file.c (first primary opener
 * is master, root authenticated, render has no master) and
 * drm_gem.c per-file object_idr (lowest-free handles from 1,
 * delete unknown = -EINVAL). Mirrors klib::drm_auth. */
#define EACCES_ (-13)
#define EBUSY_ (-16)
#define MAXF 32
#define MAXH 16
typedef struct{int live,render,is_master,was_master,auth;uint32_t group,magic;
  int magic_live;uint64_t tgid;uint8_t handles[MAXH];
  uint8_t prime[MAXH];} DFile;
static DFile files_[MAXF]; static uint32_t cur_group,next_group;
static int is_cur(int i){DFile*f=&files_[i];
  return f->live&&f->is_master&&f->group&&f->group==cur_group;}
static int permit_(uint32_t fl,int auth,int cur,int render,int cap){
  if((fl&4)&&!cap) return EACCES_;
  if((fl&1)&&!render&&!auth) return EACCES_;
  if((fl&2)&&!cur) return EACCES_;
  if(!(fl&32)&&render) return EACCES_;
  return 0;}
static int f_open(int render,uint64_t tgid,int cap){
  int i; for(i=0;i<MAXF;i++) if(!files_[i].live) break;
  if(i==MAXF) return -12;
  DFile*f=&files_[i]; memset(f,0,sizeof *f);
  f->live=1; f->render=render; f->auth=cap; f->tgid=tgid;
  if(!render){
    if(!cur_group){f->group=next_group++; f->is_master=1;
      f->was_master=1; f->auth=1; cur_group=f->group;}
    else f->group=cur_group;
  }
  return i;}
static int f_close(int i){
  if(!files_[i].live) return 0;
  if(is_cur(i)) cur_group=0;
  int held=0; for(int j=0;j<MAXH;j++) held+=files_[i].handles[j];
  memset(&files_[i],0,sizeof files_[i]);
  return held;}
static int f_getmagic(int i){
  DFile*f=&files_[i];
  if(!f->live||!f->group) return EINVAL_;
  if(f->magic) return (int)f->magic;
  uint32_t m=1;
  for(;;){int taken=0;
    for(int j=0;j<MAXF;j++)
      if(files_[j].live&&files_[j].group==f->group&&files_[j].magic==m) taken=1;
    if(!taken) break;
    m++;}
  f->magic=m; f->magic_live=1; return (int)m;}
static int f_authmagic(int i,uint32_t magic){
  uint32_t g=files_[i].group;
  if(!g||!magic) return EINVAL_;
  for(int j=0;j<MAXF;j++){
    DFile*x=&files_[j];
    if(x->live&&x->group==g&&x->magic==magic&&x->magic_live){
      x->auth=1; x->magic_live=0; return 0;}}
  return EINVAL_;}
static int check_perm(int i,uint64_t tgid,int cap){
  if(files_[i].was_master&&files_[i].tgid==tgid) return 0;
  return cap?0:EACCES_;}
static int f_setmaster(int i,uint64_t tgid,int cap){
  int e=check_perm(i,tgid,cap); if(e) return e;
  if(is_cur(i)) return 0;
  if(cur_group) return EBUSY_;
  if(!files_[i].group) return EINVAL_;
  if(!files_[i].is_master){
    files_[i].group=next_group++; files_[i].is_master=1;
    files_[i].auth=1; files_[i].magic=0; files_[i].magic_live=0;}
  files_[i].was_master=1; cur_group=files_[i].group; return 0;}
static int f_dropmaster(int i,uint64_t tgid,int cap){
  int e=check_perm(i,tgid,cap); if(e) return e;
  if(!is_cur(i)||!cur_group) return EINVAL_;
  cur_group=0; return 0;}
static int f_hcreate(int i,uint8_t obj){
  for(int j=0;j<MAXH;j++) if(!files_[i].handles[j]){
    files_[i].handles[j]=obj+1; return j+1;}
  return -12;}
static int f_hlookup(int i,uint32_t h){
  if(!h||h>MAXH) return -1;
  uint8_t v=files_[i].handles[h-1];
  return v?v-1:-1;}
static int f_hdelete(int i,uint32_t h){
  int o=f_hlookup(i,h); if(o<0) return EINVAL_;
  files_[i].handles[h-1]=0; files_[i].prime[h-1]=0; return o;}

/* PRIME per-file paired cache (drm_prime.c): one entry parallel to
 * each handle, dropped when that handle is deleted. obj stands in
 * for the single dma-buf identity its export cache would carry. */
static int f_padd(int i,uint8_t obj,uint32_t h){
  if(f_hlookup(i,h)!=obj) return EINVAL_;
  files_[i].prime[h-1]=obj+1; return 0;}
static int f_plookup_obj(int i,uint8_t obj){
  for(int j=0;j<MAXH;j++)
    if(files_[i].handles[j]==obj+1&&files_[i].prime[j]==obj+1)
      return j+1;
  return -1;}
static int f_plookup_handle(int i,uint32_t h){
  if(!h||h>MAXH) return -1;
  uint8_t v=files_[i].prime[h-1];
  return v?v-1:-1;}

uint64_t wrap_prime_seq(int64_t seed,int64_t nops_i,int64_t seed2){
    xs=(uint64_t)seed*2654435761ULL+(uint64_t)seed2+1; fnv=1469598103934665603ULL;
    int nops=(int)(nops_i&0x3ff); if(nops<1)nops=1;
    memset(files_,0,sizeof files_); cur_group=0; next_group=1;
    for(int i=0;i<nops;i++){
        uint64_t r=xnext();
        int op=(int)(r%8), idx=(int)((r>>8)%8);
        uint8_t obj=(uint8_t)((r>>32)%16);
        uint32_t handle=1+(uint32_t)((r>>36)%18);
        int res;
        if(op==0) res=f_open(0,10+((r>>20)%4),1);
        else if(!files_[idx].live) res=-999;
        else {
          uint8_t ao=obj; uint32_t ah=handle;
          if((r>>48)&1){
            for(int j=0;j<MAXH;j++) if(files_[idx].handles[j]){
              ah=(uint32_t)j+1; ao=(uint8_t)(files_[idx].handles[j]-1); break;}
          }
          switch(op){
            case 1: res=f_close(idx); break;
            case 2: res=f_hcreate(idx,obj); break;
            case 3: res=f_hdelete(idx,handle); break;
            case 4: res=f_padd(idx,ao,ah); break;
            case 5: res=f_plookup_obj(idx,ao); break;
            case 6: res=f_plookup_handle(idx,ah); break;
            default: res=f_hlookup(idx,handle); break;
          }
        }
        fold((uint64_t)(int64_t)res);
        uint64_t ps=0;
        for(int j=0;j<MAXH;j++) ps=ps*31+files_[idx].prime[j];
        fold(ps);
    }
    return fnv;
}

uint64_t wrap_drm_auth_seq(int64_t seed,int64_t nops_i,int64_t seed2){
    xs=(uint64_t)seed*2654435761ULL+(uint64_t)seed2+1; fnv=1469598103934665603ULL;
    int nops=(int)(nops_i&0x3ff); if(nops<1)nops=1;
    memset(files_,0,sizeof files_); cur_group=0; next_group=1;
    static const uint32_t flagtab[]={0,1,2,4,32,34,33};
    for(int i=0;i<nops;i++){
        uint64_t r=xnext();
        int op=(int)(r%10), idx=(int)((r>>8)%8);
        int render=(int)((r>>16)&1);
        uint64_t tgid=10+((r>>20)%4);
        int cap=((r>>24)%3)==0;
        uint32_t magic=(uint32_t)((r>>28)%4);
        uint8_t obj=(uint8_t)((r>>32)%16);
        uint32_t handle=1+(uint32_t)((r>>36)%18);
        uint32_t fl=flagtab[(r>>40)%7];
        int res;
        if(op==0) res=f_open(render,tgid,cap);
        else if(!files_[idx].live) res=-999;
        else switch(op){
          case 1: res=f_close(idx); break;
          case 2: res=f_getmagic(idx); break;
          case 3: res=f_authmagic(idx,magic); break;
          case 4: res=f_setmaster(idx,tgid,cap); break;
          case 5: res=f_dropmaster(idx,tgid,cap); break;
          case 6: res=f_hcreate(idx,obj); break;
          case 7: res=f_hdelete(idx,handle); break;
          case 8: res=f_hlookup(idx,handle); break;
          default: res=permit_(fl,files_[idx].auth,is_cur(idx),
                               files_[idx].render,cap); break;
        }
        fold((uint64_t)(int64_t)res);
        fold(cur_group);
        fold(files_[idx].live?(uint64_t)(is_cur(idx)*2+files_[idx].auth):9);
    }
    return fnv;
}
