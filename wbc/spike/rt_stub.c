#include <stdio.h>
/* runtime-owned ctor: registered ONCE via constructor attribute (B1 fix model) */
__attribute__((constructor(101))) void __wbc_ctor(void){ fputs("[ctor fired]\n", stderr); }
