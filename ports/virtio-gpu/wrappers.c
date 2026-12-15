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
