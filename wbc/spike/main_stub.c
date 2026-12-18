#include <stdio.h>
int foo(int), bar(int);
int main(int c, char**v){ (void)v; printf("result=%d\n", foo(c)+bar(c)); return 0; }
