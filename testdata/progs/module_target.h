// SPDX-License-Identifier: LGPL-2.1-only
// Original gobpfgo code.

#ifndef GOBPFGO_MODULE_TARGET_H
#define GOBPFGO_MODULE_TARGET_H

/*
 * MODULE_TARGET is a placeholder the tests replace, in the section names and
 * the BTF strings, with "<module>:<function>" of a module loaded on the test
 * host, padded with NUL bytes, so a checked-in object can name a host
 * module. It is 96 bytes, room for most module function names.
 */
#define MODULE_TARGET "gobpfgo_module_target_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

#endif
