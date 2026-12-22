#!/bin/bash
# dracut module, TEST INITRDS ONLY: the recorder of interactive shells (e2e-noshell), for the boot test's guests.
# deploy/baremetal/initrd/build-initrd.sh installs it only with --e2e; no production initrd holds any of it.
#
# dracut sources this file and provides $initdir, $moddir, $systemdsystemunitdir and the inst_* functions. They are used
# as ${name:?}, as in 90regalia-unlock.

check() {
    require_binaries sh readlink sed sleep || return 1
    # only when it is asked for by name, never by default
    return 255
}

depends() {
    echo systemd
}

install() {
    inst_multiple sh readlink sed sleep
    inst_simple "${moddir:?}/e2e-noshell" /usr/lib/regalia/e2e-noshell
    inst_simple "${moddir:?}/regalia-e2e-noshell.service" "${systemdsystemunitdir:?}/regalia-e2e-noshell.service"
    # wanted from /usr, in a directory the production initrd has too: the module adds three entries and no directory
    # (e2e_inventory names them)
    mkdir -p "${initdir:?}${systemdsystemunitdir:?}/sysinit.target.wants"
    ln -sfn ../regalia-e2e-noshell.service "${initdir:?}${systemdsystemunitdir:?}/sysinit.target.wants/regalia-e2e-noshell.service"
}
