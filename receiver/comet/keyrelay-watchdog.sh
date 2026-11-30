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
while true; do
  if [ -n "$(cat $G/UDC 2>/dev/null)" ]; then
    restart=0
    if [ ! -L $G/configs/b.1/hid.usb3 ] || [ "$(od -An -tx1 -N3 $G/functions/hid.usb3/report_desc | tr -d ' ')" != "06d0f1" ]; then
      log "FIDO function missing; adding"
      $D/add-fido-function.sh >> /tmp/keyrelay.log 2>&1
      restart=1
    fi
    if [ $restart = 1 ] || ! pidof keyrelay-receiver > /dev/null; then
      start_receiver
    fi
  fi
  sleep 5
done
