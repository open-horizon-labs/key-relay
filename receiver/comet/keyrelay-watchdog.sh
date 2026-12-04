#!/bin/sh
# Keeps KeyRelay running on the Comet: re-adds the FIDO USB function whenever the
# Comet rebuilds its gadget (boot, USB-setting changes) and restarts the receiver
# whenever it stops or its HID device was replaced. Started by S90keyrelay.
D=/root/keyrelay
G=/sys/kernel/config/usb_gadget/rockchip
log() { logger -t keyrelay "$*"; }
cd $D || exit 1
start_receiver() {
  # pidof, not pkill -x: the kernel truncates the process name to 15 characters.
  for pid in $(pidof keyrelay-receiver); do kill $pid; done
  for i in 1 2 3 4 5 6 7 8 9 10; do pidof keyrelay-receiver > /dev/null || break; sleep 0.3; done
  setsid ./keyrelay-receiver receiver.json >> /tmp/keyrelay.log 2>&1 < /dev/null &
  log "receiver started"
}
# True when the receiver still holds a HID device node the kernel has since replaced
# (the Comet recreates /dev/hidg* when the target's USB cable is replugged).
stale_hid() {
  for pid in $(pidof keyrelay-receiver); do
    ls -l /proc/$pid/fd 2>/dev/null | grep -q 'hidg.*(deleted)' && return 0
  done
  return 1
}
cooldown=0
while true; do
  [ $cooldown -gt 0 ] && cooldown=$((cooldown - 1))
  if [ -n "$(cat $G/UDC 2>/dev/null)" ]; then
    restart=0
    if [ ! -L $G/configs/b.1/hid.usb3 ] || [ "$(od -An -tx1 -N3 $G/functions/hid.usb3/report_desc | tr -d ' ')" != "06d0f1" ]; then
      log "FIDO function missing; adding"
      $D/add-fido-function.sh >> /tmp/keyrelay.log 2>&1
      restart=1
    fi
    if [ $restart = 0 ] && stale_hid; then
      log "HID device was replaced; restarting receiver"
      restart=1
    fi
    # After the Comet's own USB reset on a physical replug, /dev/hidg3 can exist yet refuse
    # to open (ENXIO) until the gadget is rebound. Rebind at most once a minute.
    if [ $restart = 0 ] && [ $cooldown = 0 ] && ! pidof keyrelay-receiver > /dev/null \
       && [ "$(cat /sys/class/udc/$(cat $G/UDC)/state 2>/dev/null)" = configured ] \
       && ! (exec 3<>/dev/hidg3) 2>/dev/null; then
      log "FIDO device will not open; rebinding the USB gadget"
      udc=$(cat $G/UDC); echo "" > $G/UDC; sleep 0.5; echo "$udc" > $G/UDC; sleep 1
      cooldown=12
    fi
    if [ $restart = 1 ] || ! pidof keyrelay-receiver > /dev/null; then
      start_receiver
    fi
  fi
  sleep 5
done
