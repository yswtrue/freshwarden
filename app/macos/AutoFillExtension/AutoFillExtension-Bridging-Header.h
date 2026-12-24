#ifndef AUTOFILL_EXTENSION_BRIDGING_HEADER_H
#define AUTOFILL_EXTENSION_BRIDGING_HEADER_H

/*
 * Exposes the FreshWarden read-only C ABI (core/crates/fw-ffi) to Swift.
 * Configure HEADER_SEARCH_PATHS in Xcode to include:
 *   $(SRCROOT)/../../core/crates/fw-ffi/include
 * or the output include directory created by packaging/macos/build-appex.sh.
 */
#include "freshwarden_ffi.h"

#endif /* AUTOFILL_EXTENSION_BRIDGING_HEADER_H */
