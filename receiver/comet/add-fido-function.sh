#!/bin/sh
# Turns the Comet's spare HID function (hid.usb3, an unused touchscreen mode) into a
# FIDO (CTAPHID) device at runtime. The kernel's HID gadget driver allows only four
# functions and the Comet defines four, so a fifth cannot be added.
# Undone by a reboot. Usage: add-fido-function.sh [remove]
set -u
G=/sys/kernel/config/usb_gadget/rockchip
F=$G/functions/hid.usb3
SAVE=/root/keyrelay/hid.usb3.orig
UDC=$(cat $G/UDC)
[ -n "$UDC" ] || UDC=$(ls /sys/class/udc | head -n 1)
rebind() { echo "$UDC" > $G/UDC 2>/dev/null; }
trap rebind EXIT   # never leave the Comet's keyboard and mouse disconnected
echo "" > $G/UDC
sleep 0.3
if [ "${1:-}" = "remove" ]; then
  rm -f $G/configs/b.1/hid.usb3
  if [ -d $SAVE ]; then
    for a in protocol subclass report_length; do cat $SAVE/$a > $F/$a; done
    cat $SAVE/report_desc > $F/report_desc
  fi
else
  if [ ! -d $SAVE ]; then
    mkdir -p $SAVE
    for a in protocol subclass report_length report_desc; do cat $F/$a > $SAVE/$a; done
  fi
  echo 0 > $F/protocol
  echo 0 > $F/subclass
  echo 64 > $F/report_length
  printf '\006\320\361\011\001\241\001\011\040\025\000\046\377\000\165\010\225\100\201\002\011\041\025\000\046\377\000\165\010\225\100\221\002\300' > $F/report_desc
  [ -L $G/configs/b.1/hid.usb3 ] || ln -s $F $G/configs/b.1/
fi
rebind
sleep 0.5
echo "UDC=$(cat $G/UDC) state=$(cat /sys/class/udc/$UDC/state)"
ls $G/configs/b.1/ | tr '\n' ' '; echo
ls /dev/hidg* | tr '\n' ' '; echo
