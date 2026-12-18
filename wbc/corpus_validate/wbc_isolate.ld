/* wbc page-isolation linker-script fragment (INSERT: augments the default script,
 * does NOT replace it). Forces the __wbc_enc output section onto its own 4 KiB
 * pages so it never shares a page with .text:
 *   - start aligned up to a common page boundary
 *   - location counter padded to the next page AFTER __stop___wbc_enc, so the
 *     following section begins on a fresh page too.
 * Result: every page covered by [__start___wbc_enc, page-up(__stop___wbc_enc))
 * contains only __wbc_enc bytes (plus zero padding) -> the load-time ctor can do
 * a strict RW -> decrypt -> R-X (clean W^X) without ever needing RWX.
 * COMMONPAGESIZE (0x1000 on x86-64) is the real runtime page; MAXPAGESIZE would
 * waste 2 MiB. Place it right after .text so it stays in the executable segment. */
SECTIONS
{
  __wbc_enc : ALIGN(CONSTANT(COMMONPAGESIZE))
  {
    __start___wbc_enc = .;
    *(__wbc_enc)
    __stop___wbc_enc = .;
    . = ALIGN(CONSTANT(COMMONPAGESIZE));
  }
} INSERT AFTER .text;
