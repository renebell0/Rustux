/* vDSO link layout: the whole image is pinned at VDSO_VA so the
 * kernel can map PT_LOADs verbatim and advertise the ELF header
 * address through AT_SYSINFO_EHDR. Two PT_LOADs like upstream:
 * R+X for hash/dynsym/text, RW for .dynamic/.got/.data — glibc's
 * rtld relocates the d_ptr fields inside .dynamic in place, so it
 * must be writable (a single RX segment write-faults in
 * _dl_non_dynamic_init). PT_DYNAMIC points into the RW segment so
 * glibc's symbol lookup finds DT_SYMTAB/DT_STRTAB/DT_HASH. */
PHDRS
{
  text   PT_LOAD    FLAGS(5);  /* R+X */
  data   PT_LOAD    FLAGS(6);  /* RW- */
  dynseg PT_DYNAMIC FLAGS(6);
}
SECTIONS
{
  /* Sections start one page in so that file offset == vaddr -
   * VDSO_VA across the whole image: the ELF header+phdrs at file
   * [0,0x1000) then map at VDSO_VA itself, inside the first LOAD
   * (offset 0), exactly like a normal shared object. Starting at
   * VDSO_VA directly made ld push the first section to file offset
   * 0x1000 and orphan the headers outside every PT_LOAD. */
  . = 0x7f8000001000;
  .hash : { *(.hash) } :text
  .gnu.hash : { *(.gnu.hash) } :text
  .dynsym : { *(.dynsym) } :text
  .dynstr : { *(.dynstr) } :text
  .gnu.version : { *(.gnu.version) } :text
  .gnu.version_r : { *(.gnu.version_r) } :text
  .rela.dyn : { *(.rela.dyn) } :text
  .rela.plt : { *(.rela.plt) } :text
  .text : { *(.text*) } :text
  .rodata : { *(.rodata*) } :text
  . = ALIGN(0x1000);
  .dynamic : { *(.dynamic) } :data :dynseg
  .got : { *(.got*) } :data
  .data : { *(.data*) } :data
  .bss : { *(.bss*) } :data
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
