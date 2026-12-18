/* wbc END-only page-isolation fragment (hybrid layout).
 *
 * START isolation is now done by the LLVM pass: it page-aligns each marked
 * function, so the linker gives __wbc_enc a page-aligned start address on its own
 * (sh_addralign = page). This fragment therefore does NOT align the start; it only
 * pads the location counter to the next page AFTER the section, so whatever the
 * linker places next begins on a fresh page. Together: __wbc_enc occupies whole
 * pages exclusively -> the ctor can run strict RW -> R-X (clean W^X), no RWX.
 *
 * INSERT augments the default script (does not replace it). COMMONPAGESIZE =
 * 0x1000 on x86-64 (the real runtime page); MAXPAGESIZE would waste 2 MiB. */
SECTIONS
{
  __wbc_enc :
  {
    __start___wbc_enc = .;
    *(__wbc_enc)
    __stop___wbc_enc = .;
    . = ALIGN(CONSTANT(COMMONPAGESIZE));
  }
} INSERT AFTER .text;
