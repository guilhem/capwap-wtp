#!/bin/sh
# Render the complete upstream radio/QoS defaults plus the lab's Local MAC profile.
set -eu
rev=8e34c700a65ba873eb06a2591f8d8b21697aaf9a
if [ "$#" != 1 ]; then echo "usage: $0 /path/to/freewtp-checkout" >&2; exit 2; fi
template=$(git -C "$1" show "$rev:etc/wtp.conf")
printf '%s\n' "$template" | sed \
  -e 's/name = "wtp 1";/name = "capwap-lab-wtp";/' \
  -e 's/location = "Ufficio";/location = "hwsim";/' \
  -e 's/nativeframe = true;/nativeframe = false;/' \
  -e 's/ethframe = true;/ethframe = false;/' \
  -e 's/localbridging = false;/localbridging = true;/' \
  -e 's/value = "eth1";/value = "brwtp";/' \
  -e '/"802.11_AES",/{s/,//;}' -e '/"802.11_TKIP"/d' \
  -e 's/dtlsdatachannel = true;/dtlsdatachannel = false;/' \
  -e '/presharedkey: {/,/};/d' \
  -e 's/country = "IT";/country = "FR";/'
