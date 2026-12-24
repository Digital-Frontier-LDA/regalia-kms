# shellcheck shell=bash
# Sourced by deploy/baremetal/initrd/build-initrd.sh with --e2e ONLY: what makes the boot test's initrd out of the
# production one. The test initrd is the production initrd plus one dracut module, 91regalia-e2e-noshell, and its
# inventory is the committed one plus exactly that module's entries: anything else that differs is refused, so what the
# boot test shows about the test initrd holds for the production one, the recorder aside.
E2E_MODULE=regalia-e2e-noshell
E2E_DIR="e2e/lib/boot-initrd/91$E2E_MODULE"

# e2e_module ROOT EPOCH: puts the module in the root tree dracut runs in, and asks for it there, in a dracut.conf.d
# file. Not by --add: dracut writes its arguments into the image (usr/lib/dracut/build-parameter.txt), and its command
# line stays the production build's, word for word.
e2e_module(){
  local root="$1" epoch="$2" module conf
  module="$root/usr/lib/dracut/modules.d/91$E2E_MODULE"
  conf="$root/usr/lib/dracut/dracut.conf.d/91-$E2E_MODULE.conf"
  install -D -m 0755 "$E2E_DIR/module-setup.sh" "$module/module-setup.sh" || return 1
  install -m 0755 "$E2E_DIR/e2e-noshell" "$module/e2e-noshell" || return 1
  install -m 0644 "$E2E_DIR/regalia-e2e-noshell.service" "$module/regalia-e2e-noshell.service" || return 1
  mkdir -p "$(dirname "$conf")" || return 1
  printf 'add_dracutmodules+=" %s "\n' "$E2E_MODULE" > "$conf" || return 1
  find "$module" "$conf" -exec touch -h -d "@$epoch" {} +
}

# e2e_inventory COMMITTED UNPACKED OUT: writes to OUT the inventory the test initrd must have, line for line and in
# uki.py's order (ours, generated, package; by path): COMMITTED's lines, the module's three entries, and dracut's own
# list of the modules it ran, whose new hash is taken from the image (UNPACKED) only once that list, without the
# module's one line, is byte for byte the committed one.
e2e_inventory(){
  local committed="$1" unpacked="$2" out="$3" list was now line units=usr/lib/systemd/system
  list="$unpacked/usr/lib/dracut/modules.txt"
  [ -f "$list" ] || { echo "build-initrd: the test initrd holds no usr/lib/dracut/modules.txt" >&2; return 1; }
  [ "$(grep -cxF -- "$E2E_MODULE" "$list")" = 1 ] \
    || { echo "build-initrd: dracut did not list $E2E_MODULE exactly once in usr/lib/dracut/modules.txt" >&2; return 1; }
  was="$(grep -vxF -- "$E2E_MODULE" "$list" | sha256sum | cut -d' ' -f1)"
  now="$(sha256sum < "$list" | cut -d' ' -f1)"
  line="generated dracut f 0644 0:0 usr/lib/dracut/modules.txt"
  [ "$(grep -cxF -- "$line $was" "$committed")" = 1 ] \
    || { echo "build-initrd: without $E2E_MODULE, the test initrd's dracut modules are not the committed inventory's" >&2; return 1; }
  {
    echo "# TEST inventory (build-initrd.sh --e2e): the boot test's initrd, never a host's. It is $committed"
    echo "# with the entries of the test's dracut module $E2E_MODULE; uki.py takes it only by --initrd-inventory."
    grep '^ours ' "$committed"
    {
      grep '^generated ' "$committed" | grep -vxF -- "$line $was"
      echo "$line $now"
      echo "generated dracut f 0755 0:0 usr/lib/regalia/e2e-noshell $(sha256sum < "$E2E_DIR/e2e-noshell" | cut -d' ' -f1)"
      echo "generated dracut f 0644 0:0 $units/regalia-e2e-noshell.service $(sha256sum < "$E2E_DIR/regalia-e2e-noshell.service" | cut -d' ' -f1)"
      echo "generated dracut l 0777 0:0 $units/sysinit.target.wants/regalia-e2e-noshell.service ../regalia-e2e-noshell.service"
    } | LC_ALL=C sort -t' ' -k6,6
    grep '^package ' "$committed"
  } > "$out"
  # nothing of the committed inventory was left out (a line of a class not named above, say)
  [ "$(grep -vc '^#' "$out")" = "$(($(grep -vc '^#' "$committed") + 3))" ] \
    || { echo "build-initrd: the test inventory is not the committed one plus three entries" >&2; return 1; }
}
