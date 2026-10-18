/* Valgrind declassification hooks (K15, closes docs/04 item 4).
 *
 * Build with -DRMDQ_VALGRIND to turn secret inputs into "undefined" bytes
 * for memcheck (harness side, see docs/audit/declass_kem.c). Under that
 * build, any conditional branch or memory address inside the library that
 * depends on secret data is reported by valgrind. The library may
 * *declassify* a value when its branch outcome is a public invariant of
 * the API contract (documented at each use); normal builds compile the
 * macros out entirely. Not part of the shipped API. */
#ifndef RMDQ_DECLASS_H
#define RMDQ_DECLASS_H

#ifdef RMDQ_VALGRIND
#include <valgrind/memcheck.h>
#define RMDQ_VG_UNDEF(p, n)   VALGRIND_MAKE_MEM_UNDEFINED((p), (n))
#define RMDQ_VG_DEFINED(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))
#else
#define RMDQ_VG_UNDEF(p, n)   ((void)0)
#define RMDQ_VG_DEFINED(p, n) ((void)0)
#endif

#endif
