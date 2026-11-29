// SPDX-License-Identifier: Apache-2.0

// Public CLI option structure parsed for the gateway executable.
namespace gateway;

struct CliArgs {
    show_help:    bool      = false,
    check_config: bool      = false,
    config_path:  u8[..256] = [],
}
